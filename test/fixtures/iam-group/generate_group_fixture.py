#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generates the synthetic IAM group evidence fixture `review-a/` (offline, invented values).

Run from this directory: python generate_group_fixture.py
The output is deterministic (sorted keys, LF, trailing newline).
"""
import json
import os

ACCT = "111111111111"
OTHER = "222222222222"
FRESH = "2026-11-30T12:00:00Z"
FRESH_LATER = "2026-11-30T18:00:00Z"
STALE = "2026-11-21T00:00:00Z"
STALE_LATER = "2026-11-25T00:00:00Z"


def G(name, acct=ACCT): return f"arn:aws:iam::{acct}:group/{name}"
def U(name, acct=ACCT): return f"arn:aws:iam::{acct}:user/{name}"
def P(name): return f"arn:aws:iam::{ACCT}:policy/{name}"
def gid(n): return f"AGPA{n:017d}"
def uid(n): return f"AIDA{n:017d}"
def pid(n): return f"ANPA{n:017d}"


OPS = {
    "group": "GetGroup", "user": "GetUser", "group-members": "GetGroup", "user-groups": "ListGroupsForUser",
    "group-inline-policy": "GetGroupPolicy", "managed-policy": "GetPolicy", "managed-policy-version": "GetPolicyVersion",
}
obs = []


def add(subject, content, outcome="success", at=FRESH, acct=ACCT):
    op = OPS.get(subject["kind"]) or ("ListGroupPolicies" if subject.get("policyClass") == "group-inline" else "ListAttachedGroupPolicies")
    code = None if outcome == "success" else {"not-found": "NoSuchEntity", "access-denied": "AccessDenied"}.get(outcome, "ServiceFailure")
    obs.append({
        "observationId": f"g{len(obs) + 1:03d}", "sourceId": "syn",
        "request": {"service": "iam", "operation": op, "partition": "aws", "accountId": acct, "region": None},
        "subject": subject, "transport": {"outcome": outcome, "code": code},
        "observedAt": at, "collectedAt": at, "content": content if outcome == "success" else None,
    })


def group(name, n, **kw): add({"kind": "group", "arn": G(name)}, {"groupId": gid(n), "name": name, "path": "/"}, **kw)
def user(name, n, **kw): add({"kind": "user", "arn": U(name)}, {"userId": uid(n), "name": name, "path": "/"}, **kw)
def pag(truncated=False, pages=1): return {"pagesFetched": pages, "truncated": truncated}


def members(name, items, pin="unknown", truncated=False, **kw):
    add({"kind": "group-members", "group": {"arn": G(name), "groupId": pin}}, {"pagination": pag(truncated), "items": [{"arn": U(u), "userId": uid(i)} for u, i in items]}, **kw)


def inline_listing(name, names, **kw):
    add({"kind": "group-policy-listing", "group": {"arn": G(name), "groupId": "unknown"}, "policyClass": "group-inline"},
        {"pagination": pag(), "pathPrefix": None, "items": [{"by": "name", "name": x} for x in names]}, **kw)


def managed_listing(name, arns, truncated=False, **kw):
    add({"kind": "group-policy-listing", "group": {"arn": G(name), "groupId": "unknown"}, "policyClass": "group-managed-attachment"},
        {"pagination": pag(truncated), "pathPrefix": "/", "items": [{"by": "policy-arn", "policyArn": a} for a in arns]}, **kw)


def inline_policy(name, policy, file, **kw):
    add({"kind": "group-inline-policy", "group": {"arn": G(name), "groupId": "unknown"}, "policyName": policy}, {"documentFile": file}, **kw)


def policy(name, n, default, **kw): add({"kind": "managed-policy", "arn": P(name)}, {"policyId": pid(n), "awsManaged": False, "defaultVersionId": default}, **kw)
def version(name, v, default, file, **kw): add({"kind": "managed-policy-version", "policyArn": P(name), "versionId": v}, {"isDefaultVersion": default, "documentFile": file}, **kw)


DOCS = {
    "docs/ops-inline.json": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::lab-ops/*"}]},
    "docs/readonly-v1.json": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"}]},
    "docs/readonly-v2.json": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "s3:List*"], "Resource": "*"}]},
}

# ops: fully documented.
group("ops", 1)
user("alice", 1)
user("bob", 2)
members("ops", [("alice", 1), ("bob", 2)])
inline_listing("ops", ["ops-inline"])
inline_policy("ops", "ops-inline", "docs/ops-inline.json")
managed_listing("ops", [P("readonly")])
policy("readonly", 1, "v2")
version("readonly", "v1", False, "docs/readonly-v1.json")
version("readonly", "v2", True, "docs/readonly-v2.json")
# empty: documented emptiness, no policies.
group("empty", 2)
members("empty", [])
inline_listing("empty", [])
managed_listing("empty", [])
# silent: observed group, no membership or policy evidence.
group("silent", 3)
# denied: membership collection denied.
group("denied", 4)
members("denied", [], outcome="access-denied")
# partial: truncated membership.
group("partial", 5)
members("partial", [("bob", 2)], truncated=True)
# stale: only stale membership.
group("stale", 6)
members("stale", [("bob", 2)], at=STALE)
# conflict: user-side listing contradicts a complete empty group listing.
group("conflict", 7)
members("conflict", [])
add({"kind": "user-groups", "user": {"arn": U("alice"), "userId": uid(1)}}, {"pagination": pag(), "items": [{"arn": G("conflict"), "groupId": gid(7)}, {"arn": G("ops"), "groupId": gid(1)}]})
# reborn: recreated group; the old membership is history.
group("reborn", 8, at=STALE)
members("reborn", [("bob", 2)], pin=gid(8), at=STALE)
group("reborn", 8, outcome="not-found", at=STALE_LATER)
group("reborn", 9)
members("reborn", [])
# out of scope.
add({"kind": "group", "arn": G("elsewhere", OTHER)}, {"groupId": gid(10), "name": "elsewhere", "path": "/"}, acct=OTHER)

bundle = {
    "schema": "stratovigil.group-evidence-bundle/v0.1", "bundleId": "iam-group-review-a", "origin": "synthetic",
    "description": "Synthetic IAM group evidence for the access review demonstration (invented values).",
    "sources": [{"sourceId": "syn", "sourceKind": "synthetic-api", "tool": "generate_group_fixture.py", "toolVersion": "1", "knownGaps": []}],
    "observations": obs,
}
config = {
    "schema": "stratovigil.group-evidence-config/v0.1", "analysisAsOf": "2026-12-01T00:00:00Z",
    "scope": {"partition": "aws", "accountIds": [ACCT]},
    "freshness": {"policyVersion": "iam-group-review-a", "defaultMaxAgeSeconds": 86400, "perClass": []},
    "consistencyWindowSeconds": 300, "inputBoundsProfile": "m1-default",
}


def write(path, value):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(value, indent=2, sort_keys=True) + "\n")


write("review-a/group-bundle.json", bundle)
for name, doc in DOCS.items():
    write(f"review-a/{name}", doc)
write("review-a.config.json", config)
