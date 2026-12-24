# Reading an object: s3:GetObject

This page says how a request for `s3:GetObject` on one object is decided. The
engine answers for the request that is supplied, on an ARN of the form
`arn:aws:s3:::bucket/key`. A key with `*` or `?`, a bucket without a key, a
version of an object and an access point have no decision.

## What a request declares

The policies of an account grant access to an object only when that account
owns it. Amazon S3
[asks the owner of the object](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-auth-workflow-object-operation.html),
and with ACLs enabled that can be the account that wrote it. The evidence does
not hold the owner, so the request declares it in `objectOwner`, with the
identifier of an assumption:

| `state` | Meaning |
| --- | --- |
| `bucket-owner` | the account of the bucket owns the object |
| `bucket-owner-enforced` | the same, and the bucket has ACLs disabled |
| no `objectOwner` | not known |

The declaration is not compared with anything. Every outcome lists it as an
assumption, with its subject. On any other call it is an error.

## Who decides

| Source | Part |
| --- | --- |
| Policies of the caller and of its groups | grant and deny |
| Policy of the bucket | grants and denies; in one account either grant is enough |
| Boundary, session policy, SCPs, RCPs | limit and deny |
| ACLs of the bucket and of the object | not in the evidence. They can only grant |
| Block Public Access | not in the evidence. It [does not restrict](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) an authorized user of the account of the bucket |

A policy of the bucket that names a role session gives the permission to the
session itself: a boundary of the role does not limit it unless it denies.

| Case, caller and bucket in one account | Outcome |
| --- | --- |
| a Deny that applies | `REJECTED`, also when the owner is not declared: the account of the bucket can deny whoever owns the object |
| an Allow, no Deny, owner declared | `VALIDATED` |
| an Allow, no Deny, owner not declared | `UNKNOWN`, `object-owner-not-declared` |
| no Allow, ACLs declared disabled | `REJECTED` |
| no Allow otherwise | `UNKNOWN`, `unmodelled-grant-source`: an ACL may grant |

The normative vector `XACCT-08` is the third row. Its declared outcome is still
`UNKNOWN`, but the blocker is no longer the declared `unmodelled-deny-source`:
the test lists it as a deviation, and the expectations are not edited.

A bucket of another account stays `UNKNOWN`, because Block Public Access may
deny. So does a bucket whose policy was not observed.

## Keys

| Key | What is known |
| --- | --- |
| `s3:ResourceAccount`, `aws:ResourceAccount`, `aws:ResourceOrgID` | the account that the evidence has for the bucket, and its organisation. A declared value has to agree |
| the other `s3:` keys that the [reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html) lists for the call, such as `s3:ExistingObjectTag/...` and `s3:authType` | nothing: to be declared |
| `aws:SourceIp`, `aws:SecureTransport`, the keys of a VPC endpoint | as for [every request](../m4c/REQUEST_CLASSIFICATION_MODEL.md#states-of-the-context) |

## Limits

- Whether the object exists is not evaluated.
- An object encrypted with a KMS key also needs `kms:Decrypt` on the key. That
  is a request of its own, and the outcome of this one does not say it. A
  [step that reads an object](../m4a/TRANSITION_HISTORY_MODEL.md#23-the-reading-of-an-object)
  assumes that there is no such key.
- A Deny of the bucket policy that names the account of the caller is denied
  by the evaluator without the statement that does it. The outcome is
  `UNKNOWN`, with `deny-not-robust`.
- `NotIpAddress` without `IfExists` is not read by the verifier, because the
  documentation does not give its result on an absent key: a bucket policy
  that uses it leaves the outcome `UNKNOWN`.
- The verifier rebuilds the request with code of its own. The registry and its
  sources are shared with the engine.
