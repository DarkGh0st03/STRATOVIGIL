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
| Policy of the VPC endpoint, when the request goes through one | limits and denies |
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
| `aws:SourceIp`, `aws:SecureTransport`, the keys of a VPC endpoint | as for [every request](../m4c/REQUEST_CLASSIFICATION_MODEL.md#states-of-the-context), and as below through an endpoint |

## Through a VPC endpoint

A request declares in `network` that it uses none, that it comes
[from a subnet](#from-a-subnet), or the one that it goes through:

```json
{
  "state": "via-vpc-endpoint",
  "assumptionId": "our-endpoint",
  "endpointId": "vpce-0a1b",
  "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}
```

`policy` is the text of the policy of the endpoint. The one above is what AWS
attaches when nobody writes one. It
[does not replace](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html)
the other policies: without an Allow in it the request is denied, and an Allow
in it grants nothing by itself. The outcome lists the declaration as an
assumption.

| Key | Through an endpoint |
| --- | --- |
| `aws:SourceVpce` | the declared endpoint |
| `aws:SourceIp` | absent. `NotIpAddress` holds for a key that is absent, and `IpAddress` does not |
| `aws:SourceVpc`, `aws:VpcSourceIp` | present, with a value to be declared |
| `aws:ViaAWSService` | `false`. A call that a service makes for the caller [does not keep the VPC of the first one](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html) |
| `aws:CalledVia`, `aws:CalledViaFirst`, `aws:CalledViaLast` | absent, for the same reason |
| `aws:SourceVpcArn`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths` | nothing is known: AWS gives them for some services only |

Every statement has to have the principal `"*"`. Another one leaves the
outcome `UNKNOWN`, also `{"AWS": "*"}`: the evaluator does not read it, and
for a gateway endpoint AWS asks for `"*"` and a condition on
`aws:PrincipalArn`. For any action other than `s3:GetObject` a request through
an endpoint is `UNKNOWN`.

## From a subnet

A request can declare its subnet and leave the rest to the evidence:

```json
{
  "state": "from-vpc-subnet",
  "assumptionId": "our-subnet",
  "subnetArn": "arn:aws:ec2:eu-west-1:111122223333:subnet/subnet-0a1b"
}
```

The outcome lists the assumption with this text: the caller itself sends the
request from an IPv4 address of that subnet, by the regional name of Amazon S3
as the Amazon DNS server gives it, and through no proxy. Names for dual-stack,
FIPS or accelerated access, the global name and the own names of an endpoint
are outside it.

### What the evidence holds

The observations of the resources, with these attributes. Each name begins
with `network.`; `outpost` and `route-table` can be observed to be absent.

| Resource | Attributes |
| --- | --- |
| `subnet` | `vpc`, `route-table` (absent: the main one of the VPC), `zone-type`, `outpost` |
| `vpc` | `main-route-table`; `dns-support`, `dns-hostnames` and `amazon-dns` (the DHCP options name only the Amazon DNS server); `s3-prefix-list` and `dynamodb-prefix-list`, the IPv4 ones of the region; `s3-endpoints` and one `s3-endpoint:<id>` for each endpoint for Amazon S3, of any type and state; `dns-overrides` and one `dns-override:<domain>` for each private hosted zone, Resolver rule, DNS Firewall rule and interface endpoint that comes with a Route 53 Profile |
| `route-table` | `vpc`, `routes`, and for each route `route:<destination>` with its target and `route-state:<destination>` |
| `vpc-endpoint` | `vpc`, `service`, `type`, `state`, `private-dns`, `private-dns-inbound-only`, `dns-record-ip-type`; the policy is in the slot of the resource policy |

`s3-endpoints`, `dns-overrides` and `routes` have the value `complete` when
their list is. The region of the bucket is that of its observation.

### What is derived

| Way | When | Keys |
| --- | --- | --- |
| a gateway endpoint | the route table of the subnet sends the prefix list of Amazon S3 to an available gateway endpoint of the VPC | `aws:SourceVpce` and `aws:SourceVpc` from the evidence, `aws:VpcSourceIp` present with a value to be declared, in a block of a local route, `aws:SourceIp` absent. The other keys of an endpoint can be absent, since AWS gives them for some services only; a value has to be that of the VPC, the account or its organization. The policy of the endpoint takes part, from its slot |
| no endpoint | no route for that prefix list, and the default route leads to an internet gateway | the keys of an endpoint absent, `aws:SourceIp` present, public and to be declared |

Both ways also settle what the assumption says of the request itself:

| Key | Value |
| --- | --- |
| `aws:RequestedRegion` | the region of the subnet, since the regional name of another one is outside the assumption and the bucket is in that region too |
| `aws:ViaAWSService` | `false`: the caller itself sends the request |
| `aws:CalledVia`, `aws:CalledViaFirst`, `aws:CalledViaLast` | absent, as no [service in between](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html) sends it |
| `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:SourceOrgPaths` | absent, as only the request of a service for one of its resources has them |

A request that declares another value of a key of these tables, or that it
varies, contradicts itself: `UNKNOWN`, with
`context-inconsistent-with-evidence`. The verifier works the same values out by
itself. The key of an encrypted object is in the region of the bucket, so a step
that names a key of another region than the subnet's has no such request either
(`request-mismatch`).

Everything else gives `UNKNOWN`, with `network-not-derived` or, when the
evidence contradicts itself, `network-evidence-contradicted`:

- an [interface endpoint with private DNS](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html),
  which takes the name of Amazon S3 and which no route table shows. Private DNS
  for the inbound Resolver only leaves the gateway endpoint in use; without a
  route to one, the way is open;
- a [private hosted zone](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-private-considerations.html),
  rule or [Profile](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/profiles.html)
  that can answer for the name, or a DNS setting that is off;
- a route that may be
  [more specific](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)
  than the prefix list: any public block or other prefix list. Private blocks,
  IPv6 and the prefix list of DynamoDB are not;
- a NAT device, a transit gateway or any other target of the default route, and
  a route that is not active;
- a bucket of another region or of one that is not known, and a subnet of a
  Local Zone, a Wavelength Zone or an Outpost;
- a list that is not said to be complete, and an attribute that is missing or
  has a name that is not in the table;
- observations of one resource that are all fresh and do not say the same. A
  route that was removed between two of them would otherwise remain;
- a statement of the policy of the endpoint whose principal is not `"*"`, with
  `endpoint-principal-not-read`.

A declared value of a derived key has to be the same, and one of a key known in
part has to fit. Such a key cannot be a variable of the environment: a domain
with its possible values can say how it varies. A public address is one outside
the blocks that the
[IANA registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)
keeps from the internet and outside multicast. The blocks for documentation
count as public, because examples use them. A way that rests on more than 63
observations gives `UNKNOWN`: a claim could not list them.

A [call that Amazon S3 makes with a key](KEY_USE_MODEL.md#a-call-that-amazon-s3-makes)
after such a read keeps the source address, unless the way is a gateway
endpoint. The verifier derives the
way from the snapshot with code and names of its own.

## Limits

- Whether the object exists is not evaluated.
- `s3:TlsVersion` is not compared with `aws:SecureTransport`.
- Whether a declared endpoint exists, has that policy and reaches the bucket is
  not evaluated, and neither is whether the subnet is the one of the caller.
  A list is complete when the evidence says so: nothing here can check it.
  Security groups and network ACLs are not read. AWS also restricts how such a policy may be written, for
  example its wildcards. That is not checked.
- An object encrypted with a KMS key also needs `kms:Decrypt` on the key. That
  is a [request of its own](KEY_USE_MODEL.md), and the outcome of this one does not say it. A
  [step that reads an object](../m4a/TRANSITION_HISTORY_MODEL.md#23-the-reading-of-an-object)
  asks for both.
- A Deny of the bucket policy that names the account of the caller is denied
  by the evaluator without the statement that does it. The outcome is
  `UNKNOWN`, with `deny-not-robust`.
- The verifier rebuilds the request with code of its own. The registry and its
  sources are shared with the engine.
