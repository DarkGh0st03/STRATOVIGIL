# SPDX-License-Identifier: AGPL-3.0-or-later
"""AWS record/replay hook, loaded by Python at start-up through PYTHONPATH.

No Prowler or Cartography file changes. The hook wraps
botocore.client.BaseClient.__init__, which aiobotocore clients inherit, and
answers every AWS call in `before-call`, so botocore sends nothing.

SV_MODE   off     the hook is not installed (network probe, emulator seeding)
          record  calls go to the emulator at SV_EMULATOR_URL and are stored
          replay  calls are answered from the fixture SV_FIXTURE
SV_DATA   directory of the call log and of the recordings

It fails closed. A wrong mode, an unreadable fixture or a failed installation
ends the interpreter or the call, and leaves a `hook-error` line in the call
log. Every call leaves one line. The validity gate reads those lines.
"""

import copy
import json
import os
import sys
import threading
import time

_MODE = os.environ.get("SV_MODE", "")
_DATA = os.environ.get("SV_DATA", "/sv/data")
_LOCK = threading.Lock()
_STATE = {"task": None}


def _append(directory, record):
    folder = os.path.join(_DATA, directory)
    os.makedirs(folder, exist_ok=True)
    with _LOCK, open(os.path.join(folder, f"{os.getpid()}.jsonl"), "a", encoding="utf-8") as out:
        out.write(json.dumps(record, sort_keys=True) + "\n")


def _task_name():
    """Celery task of this process. A worker process runs exactly one task."""
    if _STATE["task"] is None:
        celery = sys.modules.get("celery")
        current = getattr(celery, "current_task", None) if celery else None
        _STATE["task"] = getattr(current, "name", None)
    return _STATE["task"]


def _log(outcome, **fields):
    _append("calls", {"task": _task_name(), "pid": os.getpid(), "outcome": outcome, **fields})


def _stop(error):
    # An exception in sitecustomize is printed and ignored by Python, which
    # would leave the program running without the hook.
    try:
        _log("hook-error", detail=repr(error))
    finally:
        sys.stderr.write(f"[sv-hook] {error!r}\n")
        sys.stderr.flush()
        os._exit(97)


class _Http:
    """The part of an HTTP response botocore reads after `before-call`."""

    def __init__(self, status_code):
        self.status_code = status_code
        self.headers = {}
        self.content = b""
        self.text = ""
        self.raw = None


class _AsyncContent:
    def __init__(self, file):
        self._file = file

    async def read(self, amount=-1):
        return self._file.read(amount)


class _AsyncResponse:
    """The part of an aiohttp response that aiobotocore's StreamingBody wraps."""

    def __init__(self, file):
        self.content = _AsyncContent(file)

    async def read(self):
        return await self.content.read()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    def close(self):
        pass


def _async_stream(file, length):
    from aiobotocore.response import StreamingBody

    return StreamingBody(_AsyncResponse(file), length)


def _main():
    import botocore.client
    from botocore.exceptions import ClientError
    from botocore.handlers import BUILTIN_HANDLERS
    from botocore.response import StreamingBody

    import sv_replay_core as core

    fixture = core.Fixture.load(os.environ["SV_FIXTURE"]) if _MODE == "replay" else None
    overrides = core.Fixture.load(os.environ["SV_OVERRIDES"]) if _MODE == "record" else fixture
    emulator_clients = {}
    creating_emulator_client = threading.local()

    def decode(text, is_async):
        stream = _async_stream if is_async else StreamingBody
        return json.loads(text, object_hook=lambda obj: core.decode_value(obj, stream))

    def emulator_client(service, region):
        client = emulator_clients.get((service, region))
        if client is None:
            import boto3
            from botocore.config import Config

            creating_emulator_client.on = True
            try:
                client = boto3.session.Session(
                    aws_access_key_id="testing", aws_secret_access_key="testing"
                ).client(
                    service,
                    region_name=region or "us-east-1",
                    endpoint_url=os.environ["SV_EMULATOR_URL"],
                    config=Config(
                        s3={"addressing_style": "path"},
                        retries={"total_max_attempts": 1},
                        connect_timeout=5,
                        read_timeout=60,
                    ),
                )
            finally:
                creating_emulator_client.on = False
            # The calling client runs botocore's after-call handlers on what it
            # receives (it decodes IAM policies, for example). They must not
            # run here as well.
            for event, handler, *_ in BUILTIN_HANDLERS:
                if event.startswith("after-call"):
                    client.meta.events.unregister(event, handler)
            emulator_clients[(service, region)] = client
        return client

    def ask_emulator(service, region, operation, params):
        """Returns (provenance, status, response) as the emulator answers."""
        try:
            response = emulator_client(service, region)._make_api_call(operation, copy.deepcopy(params))
            return "recorded", response["ResponseMetadata"]["HTTPStatusCode"], response
        except ClientError as error:
            response = error.response
            status = response.get("ResponseMetadata", {}).get("HTTPStatusCode", 400)
            reason = core.gap_reason(status, response.get("Error", {}).get("Code"), operation)
        except Exception as error:  # an HTML error page does not parse
            reason = type(error).__name__
        if reason is None:
            return "recorded", status, response
        return ("emulator-gap", *core.gap_response(service, operation, reason))

    def install(client):
        is_async = type(client).__module__.startswith("aiobotocore")

        def keep_parameters(params, context=None, **_):
            context["sv_parameters"] = copy.deepcopy(params)

        def answer(model, context=None, **_):
            service = model.service_model.service_name
            operation = model.name
            region = context.get("client_region") or client.meta.region_name
            call = {
                "client": "async" if is_async else "sync",
                "service": service,
                "region": region,
                "operation": operation,
            }
            try:
                key = core.request_key(service, region, operation, context["sv_parameters"])
                with _LOCK:
                    entry = overrides.override(service, operation)
                    if entry is None and _MODE == "replay":
                        entry = fixture.next_response(key)
                if entry is None and _MODE == "record":
                    provenance, status, response = ask_emulator(
                        service, region, operation, context["sv_parameters"]
                    )
                    body = core.body_text(status, response)
                    entry = {
                        "at": time.time(),
                        "provenance": provenance,
                        "key": key,
                        "sha256": core.sha256(body),
                        "body": body,
                    }
                    _append("recordings", entry)
            except Exception as error:
                _log("hook-error", detail=repr(error), **call)
                raise
            if entry is None:
                _log("unmapped", key=key, **call)
                status, response = core.unmapped_response(service, region, operation)
                return _Http(status), response
            stored = decode(entry["body"], is_async)
            _log(
                "answered",
                provenance=entry["provenance"],
                sha256=entry["sha256"],
                status=stored["status"],
                **call,
            )
            return _Http(stored["status"]), stored["response"]

        client.meta.events.register_first("before-parameter-build", keep_parameters, "sv-parameters")
        client.meta.events.register_first("before-call", answer, "sv-answer")

    original = botocore.client.BaseClient.__init__

    def __init__(self, *args, **kwargs):
        original(self, *args, **kwargs)
        if not getattr(creating_emulator_client, "on", False):
            _task_name()
            install(self)

    botocore.client.BaseClient.__init__ = __init__


def _has_botocore():
    import importlib.util

    return importlib.util.find_spec("botocore") is not None


if _MODE not in ("off", "record", "replay"):
    _stop(ValueError(f"SV_MODE is {_MODE!r}"))
elif _MODE != "off" and _has_botocore():
    # Interpreters of the image without botocore cannot call AWS through it.
    try:
        _main()
    except Exception as startup_error:
        _stop(startup_error)
