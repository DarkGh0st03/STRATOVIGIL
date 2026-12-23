# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure part of the AWS record/replay hook: standard library only.

Canonical request keys, JSON encoding of response values, fixture loading and
response selection. sitecustomize.py connects it to botocore.
"""

import base64
import datetime as dt
import hashlib
import io
import json
import re

FIXTURE_SCHEMA = "stratovigil.replay-fixture/v0.1"
PROVENANCES = ("recorded", "emulator-gap", "override", "hand-authored")
UNMAPPED_CODE = "StratovigilReplayUnmapped"
GAP_PREFIX = "StratovigilEmulatorGap: "
GAP_REQUEST_ID = "sv-emulator-gap"

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?")
_IDEMPOTENCY_KEYS = frozenset({"ClientToken", "ClientRequestToken", "IdempotencyToken"})
_TAGS = frozenset({"__datetime__", "__date__", "__bytes__", "__stream__"})


class HookError(Exception):
    """The hook cannot answer reliably. Never turned into an AWS response."""


def encode_value(value):
    """`default` function of json.dumps for the types botocore returns."""
    if isinstance(value, dt.datetime):
        return {"__datetime__": value.isoformat()}
    if isinstance(value, dt.date):
        return {"__date__": value.isoformat()}
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes__": base64.b64encode(bytes(value)).decode("ascii")}
    if hasattr(value, "read"):
        return {"__stream__": base64.b64encode(value.read()).decode("ascii")}
    raise HookError(f"value of type {type(value).__name__} cannot be stored")


def decode_value(obj, stream=None):
    """`object_hook` of json.loads, inverse of encode_value.

    `stream` builds a response stream from (file object, length).
    """
    if len(obj) != 1:
        return obj
    ((tag, text),) = obj.items()
    if tag not in _TAGS:
        return obj
    if tag == "__datetime__":
        return dt.datetime.fromisoformat(text)
    if tag == "__date__":
        return dt.date.fromisoformat(text)
    raw = base64.b64decode(text, validate=True)
    if tag == "__bytes__":
        return raw
    return stream(io.BytesIO(raw), len(raw)) if stream else io.BytesIO(raw)


def _canonical(value, name=None):
    if name in _IDEMPOTENCY_KEYS:
        return "<token>"
    if isinstance(value, dict):
        return {k: _canonical(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(v) for v in value]
    if isinstance(value, (dt.datetime, dt.date)):
        return "<time>"
    if isinstance(value, str) and _TIME.fullmatch(value):
        return "<time>"
    if hasattr(value, "read"):
        raise HookError("a request with a stream has no canonical key")
    return value


def request_key(service, region, operation, params):
    """Canonical identity of one request.

    Two things are replaced because they differ in every run: idempotency
    tokens and times. List order is kept.
    """
    return json.dumps(
        [service, region or "", operation, _canonical(params or {})],
        sort_keys=True,
        separators=(",", ":"),
        default=encode_value,
    )


def body_text(status, response):
    """Stored form of one response: the exact text that is hashed."""
    return json.dumps(
        {"response": response, "status": status},
        sort_keys=True,
        separators=(",", ":"),
        default=encode_value,
    )


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def gap_reason(status, error_code, operation):
    """Why an emulator response means "not implemented", or None.

    An emulator answers 5xx for an operation it lacks and a 4xx without a
    symbolic code for a path it does not route. AWS errors carry a symbolic
    code, except for HEAD requests, which have no body.
    """
    code = str(error_code or "")
    if status >= 500:
        return f"HTTP {status}"
    if status >= 400 and (code == "" or code.isdigit()) and not operation.startswith("Head"):
        return f"HTTP {status} without error code"
    return None


def gap_response(service, operation, reason):
    """Transport used for an emulator gap.

    AccessDenied is only what makes the caller degrade in a repeatable way.
    It is not an AWS authorization decision: the entry's provenance says so.
    """
    return 403, {
        "Error": {
            "Code": "AccessDenied",
            "Message": f"{GAP_PREFIX}{service}:{operation} not served by the emulator ({reason})",
        },
        "ResponseMetadata": {"HTTPStatusCode": 403, "RequestId": GAP_REQUEST_ID},
    }


def unmapped_response(service, region, operation):
    return 400, {
        "Error": {
            "Code": UNMAPPED_CODE,
            "Message": f"No stored response for {service}:{operation} in {region}",
        },
        "ResponseMetadata": {"HTTPStatusCode": 400},
    }


class Fixture:
    """Stored responses by request key, and overrides by operation."""

    def __init__(self, lines):
        lines = iter(lines)
        header = json.loads(next(lines, "null"))
        if not isinstance(header, dict) or header.get("schema") != FIXTURE_SCHEMA:
            raise HookError("the fixture has no valid header")
        self.header = header
        self._by_key = {}
        self._overrides = {}
        for number, line in enumerate(lines, start=2):
            entry = json.loads(line)
            if entry["provenance"] not in PROVENANCES:
                raise HookError(f"line {number}: unknown provenance")
            if sha256(entry["body"]) != entry["sha256"]:
                raise HookError(f"line {number}: the response does not match its digest")
            if entry["provenance"] == "override":
                target = (entry["service"], entry["operation"])
                if target in self._overrides:
                    raise HookError(f"line {number}: second override of {target}")
                self._overrides[target] = entry
            else:
                self._by_key.setdefault(entry["key"], []).append(entry)
        self._served = {}

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as handle:
            return cls(handle)

    def override(self, service, operation):
        return self._overrides.get((service, operation))

    def next_response(self, key):
        """Responses of one key in stored order; the last one repeats."""
        entries = self._by_key.get(key)
        if entries is None:
            return None
        index = self._served.get(key, 0)
        self._served[key] = index + 1
        return entries[min(index, len(entries) - 1)]
