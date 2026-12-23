# SPDX-License-Identifier: AGPL-3.0-or-later
"""Drives the unmodified Prowler App through its public REST API.

Runs inside the api container: sign-up, provider with invented keys,
connection test, scan, Attack Paths scan, every predefined query and an
inventory of the graph. It stores what the API answers and judges nothing.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://localhost:8080/api/v1"
MEDIA_TYPE = "application/vnd.api+json"
OUT = os.path.join(os.environ.get("SV_DATA", "/sv/data"), "api")
ACCOUNT = "123456789012"
EMAIL = "harness@example.com"
# The two example keys of the AWS documentation, not credentials.
EXAMPLE_KEYS = {
    "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
    "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}
INVENTORY = (
    "AWSAccount", "AWSRole", "AWSPolicy", "AWSPolicyStatement", "EC2Instance",
    "EC2SecurityGroup", "S3Bucket", "AWSTag", "Internet", "ProwlerFinding", "AWSPrincipal",
)
FINAL = ("completed", "failed", "cancelled")
token = None


def call(method, path, body=None, expect=(200,)):
    request = urllib.request.Request(BASE + path, method=method)
    request.add_header("Accept", MEDIA_TYPE)
    if body is not None:
        request.data = json.dumps({"data": body}).encode()
        request.add_header("Content-Type", MEDIA_TYPE)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    if status not in expect:
        sys.exit(f"{method} {path}: HTTP {status}: {raw[:500]!r}")
    return status, json.loads(raw) if raw else None


def save(name, value):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as out:
        json.dump(value, out, indent=1, sort_keys=True)


def wait(read, seconds):
    """Polls until read() returns an object in a final state."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = read()
        if value is not None and value["attributes"]["state"] in FINAL:
            return value
        time.sleep(3)
    sys.exit("timeout")


def step(message):
    print(f"{time.strftime('%H:%M:%S', time.gmtime())} {message}", flush=True)


os.makedirs(OUT)
password = os.environ["SV_APP_PASSWORD"]
call("POST", "/users", {"type": "users", "attributes": {
    "name": "harness", "email": EMAIL, "password": password, "company_name": "harness"}}, (201,))
token = call("POST", "/tokens", {"type": "tokens", "attributes": {
    "email": EMAIL, "password": password}})[1]["data"]["attributes"]["access"]

provider = call("POST", "/providers", {"type": "providers", "attributes": {
    "provider": "aws", "uid": ACCOUNT, "alias": "synthetic"}}, (201,))[1]["data"]["id"]
relation = {"provider": {"data": {"type": "providers", "id": provider}}}
call("POST", "/providers/secrets", {"type": "provider-secrets", "attributes": {
    "name": "example-keys", "secret_type": "static", "secret": EXAMPLE_KEYS},
    "relationships": relation}, (201,))
task = call("POST", f"/providers/{provider}/connection", expect=(202,))[1]["data"]["id"]
wait(lambda: call("GET", f"/tasks/{task}")[1]["data"], 300)
save("connection.json", call("GET", f"/providers/{provider}")[1])
step("connection tested")

call("POST", "/scans", {"type": "scans", "attributes": {"name": "harness"},
                        "relationships": relation}, (202,))
scan_list = f"/scans?filter[provider]={provider}"


def only_scan():
    data = call("GET", scan_list)[1]["data"]
    if len(data) > 1:
        sys.exit("more than one scan")
    return data[0] if data else None


scan = wait(only_scan, 1800)
save("scan.json", scan)
step(f"scan {scan['attributes']['state']}")


def attack_paths_scan():
    for item in call("GET", "/attack-paths-scans")[1]["data"]:
        if item["relationships"]["scan"]["data"]["id"] == scan["id"]:
            return item
    return None


paths = wait(attack_paths_scan, 2400)
save("attack-paths-scan.json", paths)
step(f"attack paths {paths['attributes']['state']}")

root = f"/attack-paths-scans/{paths['id']}/queries"
inventory = {}
for label in INVENTORY:
    status, result = call("POST", f"{root}/custom", {
        "type": "attack-paths-custom-query-run-requests",
        "attributes": {"query": f"MATCH (n:{label}) RETURN n LIMIT 200"}}, (200, 404))
    inventory[label] = {"status": status, "result": result}
save("inventory.json", inventory)

addresses = sorted(
    node["properties"]["publicipaddress"]
    for node in (inventory["EC2Instance"]["result"].get("data") or {"attributes": {"nodes": []}})["attributes"]["nodes"]
    if node["properties"].get("publicipaddress")
)
values = {"tag_key": "DataClassification", "tag_value": "Sensitive",
          "ip": addresses[0] if addresses else "0.0.0.0"}
queries = call("GET", root)[1]
save("queries.json", queries)
results = {}
for query in queries["data"]:
    parameters = {p["name"]: values.get(p["name"], "") for p in query["attributes"]["parameters"]}
    status, result = call("POST", f"{root}/run", {
        "type": "attack-paths-query-run-requests",
        "attributes": {"id": query["id"], "parameters": parameters}}, (200, 400, 404, 500))
    results[query["id"]] = {"status": status, "parameters": parameters, "result": result}
save("query-results.json", results)
step(f"{len(results)} queries, {sum(r['status'] == 200 for r in results.values())} with results")
