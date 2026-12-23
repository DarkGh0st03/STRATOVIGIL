# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests of the hook against the botocore and aiobotocore of the pinned image.

Runs inside that image, without a network (tools/harness/README.md gives the
command). For each protocol, a local HTTP server answers a call once through
botocore's own path; the answer the hook gives for the same stored response
must be equal, after everything botocore does to a response.
"""

import concurrent.futures
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

HOOK = pathlib.Path("/sv/container/hook")
sys.path.insert(0, str(HOOK))
import sv_replay_core as core  # noqa: E402

KEYS = {"aws_access_key_id": "testing", "aws_secret_access_key": "testing", "region_name": "us-east-1"}
POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]})
IAM = "https://iam.amazonaws.com/doc/2010-05-08/"
EC2 = "http://ec2.amazonaws.com/doc/2016-11-15/"

# name: (service, method, parameters, HTTP status, body as a server sends it)
CASES = {
    # botocore decodes the policy in an after-call handler. A second decoding
    # would change it: the action contains an encoded percent sign.
    "iam policy (query)": ("iam", "get_role_policy", {"RoleName": "r", "PolicyName": "p"}, 200,
        f'<GetRolePolicyResponse xmlns="{IAM}"><GetRolePolicyResult><RoleName>r</RoleName><PolicyName>p</PolicyName>'
        f'<PolicyDocument>{urllib.parse.quote(POLICY.replace("Get*", "Get%2A"))}</PolicyDocument></GetRolePolicyResult>'
        "<ResponseMetadata><RequestId>i</RequestId></ResponseMetadata></GetRolePolicyResponse>"),
    "iam error (query)": ("iam", "get_role", {"RoleName": "r"}, 404,
        f'<ErrorResponse xmlns="{IAM}"><Error><Type>Sender</Type><Code>NoSuchEntity</Code><Message>none</Message></Error>'
        "<RequestId>i</RequestId></ErrorResponse>"),
    "ec2 list (ec2)": ("ec2", "describe_instances", {}, 200,
        f'<DescribeInstancesResponse xmlns="{EC2}"><requestId>i</requestId><reservationSet><item><instancesSet><item>'
        "<instanceId>i-1</instanceId><launchTime>2026-01-02T03:04:05.000Z</launchTime></item></instancesSet></item>"
        "</reservationSet></DescribeInstancesResponse>"),
    "ecr list (json)": ("ecr", "describe_repositories", {}, 200, '{"repositories":[{"repositoryName":"a","createdAt":1767323045.0}]}'),
    "ecr error (json)": ("ecr", "describe_repositories", {}, 400, '{"__type":"RepositoryNotFoundException","message":"none"}'),
    "s3 list (rest-xml)": ("s3", "list_objects_v2", {"Bucket": "b"}, 200,
        '<ListBucketResult><Name>b</Name><EncodingType>url</EncodingType><Contents><Key>a%2Fb+c%2525</Key></Contents></ListBucketResult>'),
    "s3 head error (no body)": ("s3", "head_bucket", {"Bucket": "b"}, 404, ""),
    "s3 body (stream)": ("s3", "get_object", {"Bucket": "b", "Key": "k"}, 200, "content"),
    "lambda error (rest-json)": ("lambda", "get_policy", {"FunctionName": "f"}, 404, '{"Type":"User","Message":"none","Code":"ResourceNotFoundException"}'),
}

# Asks one case; prints what the caller receives, and what a pre-hook caller
# would store for it. Runs in a process of its own because the hook is
# installed at start-up.
CLIENT = r'''
import asyncio, json, os, sys
sys.path.insert(0, "/sv/container/hook")
import sv_replay_core as core
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.handlers import BUILTIN_HANDLERS
service, method, params, endpoint, kind = json.loads(sys.argv[1])
options = dict(endpoint_url=endpoint, config=Config(s3={"addressing_style": "path"}, retries={"total_max_attempts": 1}))
keys = json.loads(sys.argv[2])
def show(outcome, value):
    if "Body" in value and hasattr(value["Body"], "read"): value["Body"] = value["Body"].read()
    metadata = value.pop("ResponseMetadata", {})
    print(core.body_text(metadata.get("HTTPStatusCode"), {"outcome": outcome, "value": value}))
if kind == "async":
    import aioboto3
    async def ask():
        async with aioboto3.Session(**keys).client(service, **options) as client:
            try:
                value = await getattr(client, method)(**params)
                if "Body" in value:
                    start = await value["Body"].read(3)
                    async with value["Body"] as stream: value["Body"] = start + await stream.read()
                show("ok", value)
            except ClientError as error: show(type(error).__name__, error.response)
    asyncio.run(ask())
else:
    import boto3
    client = boto3.session.Session(**keys).client(service, **options)
    if kind == "raw":
        for event, handler, *_ in BUILTIN_HANDLERS:
            if event.startswith("after-call"): client.meta.events.unregister(event, handler)
    try:
        value = getattr(client, method)(**params)
        if kind == "raw": print(core.body_text(value["ResponseMetadata"]["HTTPStatusCode"], value))
        else: show("ok", value)
    except ClientError as error:
        if kind == "raw": print(core.body_text(error.response["ResponseMetadata"]["HTTPStatusCode"], error.response))
        else: show(type(error).__name__, error.response)
'''


class Endpoint:
    """A local AWS endpoint that gives one answer and counts the requests."""

    def __init__(self, status, body):
        endpoint = self
        self.requests = 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                endpoint.requests += 1
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                raw = body.encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)

            do_GET = do_POST = do_HEAD = do_PUT = answer

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def python(code, *arguments, **environment):
    env = {**os.environ, "PYTHONPATH": str(HOOK), "SV_MODE": "off", "PYTHONDONTWRITEBYTECODE": "1", **environment}
    return subprocess.run([sys.executable, "-c", code, *arguments], env=env, capture_output=True, text=True, timeout=120)


class Sandbox:
    """One data directory, one fixture and one endpoint for one check."""

    def __init__(self, case):
        self.service, self.method, self.params, status, body = case
        self.endpoint = Endpoint(status, body)
        self.data = pathlib.Path(tempfile.mkdtemp())
        self.fixture = self.data / "fixture.jsonl"
        self.write([])

    def write(self, entries):
        header = json.dumps({"schema": core.FIXTURE_SCHEMA})
        self.fixture.write_text("\n".join([header, *map(json.dumps, entries)]) + "\n")

    def ask(self, kind, code=CLIENT, **environment):
        request = json.dumps([self.service, self.method, self.params, self.endpoint.url, kind])
        settings = {"SV_DATA": str(self.data), "SV_FIXTURE": str(self.fixture), "SV_OVERRIDES": str(self.fixture),
                    "SV_EMULATOR_URL": self.endpoint.url}
        return python(code, request, json.dumps(KEYS), **{**settings, **environment})

    def lines(self, directory):
        return [json.loads(line) for file in sorted((self.data / directory).glob("*.jsonl")) for line in file.read_text().splitlines()]


def operation_of(service, method):
    import botocore.session

    client = botocore.session.get_session().create_client(
        service, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")
    return client.meta.method_to_api_mapping[method]


class Hook(unittest.TestCase):
    maxDiff = None

    def each(self, check, cases):
        """Runs the checks in parallel: each one waits for processes of its own."""
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for case, future in [(case, pool.submit(check, *case)) for case in cases]:
                with self.subTest(case):
                    future.result()

    def test_replay_equals_a_real_answer(self):
        def check(name, kind):
            box = Sandbox(CASES[name])
            real = box.ask(kind)
            self.assertEqual(real.returncode, 0, real.stderr)
            raw = box.ask("raw").stdout.strip()
            operation = operation_of(box.service, box.method)
            # botocore itself adds this parameter to a list request, before the hook reads them.
            added = {"EncodingType": "url"} if name.startswith("s3 list") else {}
            key = core.request_key(box.service, "us-east-1", operation, {**box.params, **added})
            box.write([{"provenance": "recorded", "service": box.service, "operation": operation, "key": key,
                        "sourceRun": "t", "sha256": core.sha256(raw), "body": raw}])
            before = box.endpoint.requests
            replayed = box.ask(kind, SV_MODE="replay")
            self.assertEqual(replayed.stdout, real.stdout, f"{replayed.stderr}\n{key}\n{box.lines('calls')}")
            self.assertEqual(box.endpoint.requests, before, "the hook let a request through")
            (call,) = box.lines("calls")
            self.assertEqual((call["outcome"], call["client"], call["provenance"], call["sha256"]),
                             ("answered", kind, "recorded", core.sha256(raw)))

        self.each(check, [(name, kind) for name in CASES for kind in ("sync", "async")])

    def test_record_equals_a_real_answer_and_stores_it_undecoded(self):
        def check(name, kind):
            box = Sandbox(CASES[name])
            real, raw = box.ask(kind), box.ask("raw").stdout.strip()
            recorded = box.ask(kind, SV_MODE="record")
            self.assertEqual(recorded.stdout, real.stdout, recorded.stderr)
            (entry,) = box.lines("recordings")
            self.assertEqual(entry["provenance"], "recorded")
            self.assertEqual(entry["sha256"], core.sha256(entry["body"]))
            plain = lambda text: {**json.loads(text)["response"], "ResponseMetadata": None}
            self.assertEqual(plain(entry["body"]), plain(raw))

        self.each(check, [(name, kind) for name in CASES for kind in ("sync", "async")])

    def test_an_emulator_failure_is_stored_as_a_gap(self):
        def check(_name, status, body):
            box = Sandbox(("iam", "get_role", {"RoleName": "r"}, status, body))
            result = box.ask("sync", SV_MODE="record")
            self.assertIn("AccessDenied", result.stdout, result.stderr)
            self.assertEqual(box.lines("calls")[0]["provenance"], "emulator-gap")

        self.each(check, [("html", 500, "<html>no</html>"), ("unrouted", 404, ""), ("not an answer", 200, "<html")])

    def test_an_unmapped_call_fails_and_is_logged(self):
        def check(kind):
            box = Sandbox(CASES["ecr list (json)"])
            result = box.ask(kind, SV_MODE="replay")
            self.assertIn(core.UNMAPPED_CODE, result.stdout)
            self.assertEqual(box.endpoint.requests, 0)
            (call,) = box.lines("calls")
            self.assertEqual((call["outcome"], call["service"], call["operation"]), ("unmapped", "ecr", "DescribeRepositories"))

        self.each(check, [("sync",), ("async",)])

    def test_an_override_answers_before_a_stored_response(self):
        def check(mode):
            box = Sandbox(CASES["ecr list (json)"])
            body = core.body_text(200, {"repositories": [], "ResponseMetadata": {"HTTPStatusCode": 200}})
            box.write([{"provenance": "override", "service": "ecr", "operation": "DescribeRepositories", "key": None,
                        "sourceRun": "t", "sha256": core.sha256(body), "body": body}])
            result = box.ask("sync", SV_MODE=mode)
            self.assertEqual(json.loads(result.stdout)["response"]["value"], {"repositories": []})
            self.assertEqual(box.endpoint.requests, 0)
            self.assertEqual([call["provenance"] for call in box.lines("calls")], ["override"])

        self.each(check, [("record",), ("replay",)])

    def test_the_hook_never_starts_half_installed(self):
        def check(mode, fixture):
            box = Sandbox(CASES["ecr list (json)"])
            (box.data / "damaged.jsonl").write_text("{}\n")
            environment = {"SV_FIXTURE": str(box.data / fixture)} if fixture else {}
            result = box.ask("sync", SV_MODE=mode, **environment)
            self.assertEqual((result.returncode, result.stdout), (97, ""))
            self.assertEqual([call["outcome"] for call in box.lines("calls")], ["hook-error"])

        self.each(check, [("", None), ("rpelay", None), ("replay", "absent.jsonl"), ("replay", "damaged.jsonl")])

    def test_a_failure_inside_the_hook_is_logged_and_nothing_is_sent(self):
        box = Sandbox(CASES["ecr list (json)"])
        code = CLIENT.replace("service, method, params,", "core.request_key = lambda *a: 1 / 0\nservice, method, params,", 1)
        result = box.ask("sync", code, SV_MODE="replay")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([call["outcome"] for call in box.lines("calls")], ["hook-error"])
        self.assertEqual(box.endpoint.requests, 0)


if __name__ == "__main__":
    unittest.main()
