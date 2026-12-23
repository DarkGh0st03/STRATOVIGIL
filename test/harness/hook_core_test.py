# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests of the pure part of the record/replay hook. Standard library only.

Usage: python3 test/harness/hook_core_test.py
"""

import datetime as dt
import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parents[2] / "tools/harness/container/hook"))
sys.dont_write_bytecode = True
import sv_replay_core as core  # noqa: E402


def line(provenance="recorded", key='["s3","r","Op",{}]', response=None, status=200, **changes):
    body = core.body_text(status, response or {"A": 1})
    entry = {"provenance": provenance, "service": "s3", "operation": "Op", "key": key,
             "sourceRun": "x", "sha256": core.sha256(body), "body": body}
    return json.dumps({**entry, **changes})


HEADER = json.dumps({"schema": core.FIXTURE_SCHEMA})


class RequestKey(unittest.TestCase):
    def key(self, **params):
        return core.request_key("s3", "us-east-1", "Op", params)

    def test_parameter_order_does_not_matter_and_list_order_does(self):
        self.assertEqual(self.key(a=1, b={"c": 1, "d": 2}), self.key(b={"d": 2, "c": 1}, a=1))
        self.assertNotEqual(self.key(a=[1, 2]), self.key(a=[2, 1]))

    def test_every_part_of_the_request_counts(self):
        keys = {
            self.key(), self.key(a=None), self.key(a=""), self.key(a=False), self.key(a=0), self.key(a="0"),
            self.key(a=[]), self.key(a={}), self.key(a=b"0"),
            core.request_key("s3", "us-west-2", "Op", {}), core.request_key("s3", "us-east-1", "Op2", {}),
            core.request_key("ec2", "us-east-1", "Op", {}),
        }
        self.assertEqual(len(keys), 12)

    def test_only_times_and_idempotency_tokens_are_replaced(self):
        self.assertEqual(self.key(t="2026-01-02T03:04:05Z"), self.key(t="2027-01-02T03:04:05.123+00:00"))
        self.assertEqual(self.key(t=dt.datetime(2026, 1, 2)), self.key(t="2026-01-02 03:04"))
        self.assertEqual(self.key(ClientToken="a"), self.key(ClientToken="b"))
        self.assertEqual(self.key(x=[{"ClientToken": "a"}]), self.key(x=[{"ClientToken": "b"}]))
        for left, right in (("2026-01-02", "2026-01-03"), ("2026-01-02T03:04Z x", "2026-01-02T03:05Z x")):
            self.assertNotEqual(self.key(t=left), self.key(t=right))
        self.assertNotEqual(self.key(NextToken="a"), self.key(NextToken="b"))

    def test_a_stream_has_no_key(self):
        with self.assertRaises(core.HookError):
            self.key(Body=io.BytesIO(b"x"))


class Encoding(unittest.TestCase):
    def test_values_survive_storage(self):
        value = {"at": dt.datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=dt.timezone.utc), "day": dt.date(2026, 1, 2),
                 "raw": b"\x00\xff", "text": "caf\u00e9", "list": [1, 1.5, None, True]}
        body = core.body_text(200, value)
        self.assertEqual(json.loads(body, object_hook=core.decode_value), {"response": value, "status": 200})

    def test_a_stream_is_stored_and_given_back(self):
        body = core.body_text(200, {"Body": io.BytesIO(b"abc")})
        self.assertEqual(json.loads(body, object_hook=core.decode_value)["response"]["Body"].read(), b"abc")

    def test_an_ordinary_one_field_object_is_not_decoded(self):
        self.assertEqual(core.decode_value({"Key": "2026-01-02"}), {"Key": "2026-01-02"})

    def test_an_unknown_type_is_refused(self):
        with self.assertRaises(core.HookError):
            core.body_text(200, {"x": object()})


class Gap(unittest.TestCase):
    def test_what_counts_as_a_gap(self):
        for status, code, operation in ((500, "InternalError", "GetX"), (501, None, "HeadX"), (404, "404", "GetX"),
                                        (404, "", "GetX"), (400, None, "GetX")):
            self.assertIsNotNone(core.gap_reason(status, code, operation), (status, code, operation))
        for status, code, operation in ((404, "NoSuchEntity", "GetX"), (403, "AccessDenied", "GetX"),
                                        (404, "404", "HeadBucket"), (200, None, "GetX"), (399, None, "GetX")):
            self.assertIsNone(core.gap_reason(status, code, operation), (status, code, operation))

    def test_a_gap_is_recognisable_whatever_its_transport_says(self):
        status, response = core.gap_response("ses", "ListX", "HTTP 500")
        self.assertEqual((status, response["Error"]["Code"]), (403, "AccessDenied"))
        self.assertTrue(response["Error"]["Message"].startswith(core.GAP_PREFIX + "ses:ListX "))
        self.assertEqual(response["ResponseMetadata"]["RequestId"], core.GAP_REQUEST_ID)


class FixtureTest(unittest.TestCase):
    def test_responses_of_one_request_in_order_then_the_last(self):
        fixture = core.Fixture([HEADER, line(response={"n": 1}), line(response={"n": 2}), line(key="other")])
        served = [json.loads(fixture.next_response('["s3","r","Op",{}]')["body"])["response"]["n"] for _ in range(4)]
        self.assertEqual(served, [1, 2, 2, 2])
        self.assertIsNone(fixture.next_response("absent"))

    def test_an_override_answers_the_operation_only(self):
        fixture = core.Fixture([HEADER, line("override", key=None)])
        self.assertIsNotNone(fixture.override("s3", "Op"))
        self.assertIsNone(fixture.override("s3", "Op2"))
        self.assertIsNone(fixture.override("ec2", "Op"))

    def test_a_fixture_that_cannot_be_trusted_is_refused(self):
        for lines in ([], ["{}"], [HEADER, line(sha256="0" * 64)], [HEADER, line(provenance="guess")],
                      [HEADER, "{"], [HEADER, line("override", key=None), line("override", key=None)]):
            with self.assertRaises((core.HookError, ValueError)):
                core.Fixture(lines)


if __name__ == "__main__":
    unittest.main()
