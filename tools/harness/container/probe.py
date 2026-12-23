# SPDX-License-Identifier: AGPL-3.0-or-later
"""Network probe. Run inside the worker container with SV_MODE=off.

Arguments: tcp:<host>:<port>, udp:<host>:<port>, dns:<name>, aws:<service>.
Prints one JSON object: for each target, whether it was reached and how it
failed. It says nothing about what should be reachable; the gate does.
"""

import json
import socket
import sys


def tcp(host, port):
    socket.create_connection((host, int(port)), timeout=5).close()


def udp(host, port):
    # A DNS question: without an answer the target was not reached.
    question = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03aws\x06amazon\x03com\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(question, (host, int(port)))
        sock.recvfrom(512)


def dns(name):
    socket.getaddrinfo(name, 443)


def aws(service):
    import boto3
    from botocore.config import Config

    boto3.session.Session(
        aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1"
    ).client(
        service, config=Config(connect_timeout=5, read_timeout=5, retries={"total_max_attempts": 1})
    ).get_caller_identity()


KINDS = {"tcp": tcp, "udp": udp, "dns": dns, "aws": aws}
results = {}
for target in sys.argv[1:]:
    kind, *arguments = target.split(":")
    try:
        KINDS[kind](*arguments)
        results[target] = {"reached": True, "error": None}
    except Exception as error:
        # An AWS error answer means that something answered.
        answered = type(error).__name__ == "ClientError"
        results[target] = {"reached": answered, "error": type(error).__name__}
json.dump(results, sys.stdout, sort_keys=True)
