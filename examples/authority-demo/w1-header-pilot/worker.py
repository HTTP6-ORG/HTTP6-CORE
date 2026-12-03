"""Process authenticated charge and W1 status requests from the TLS transport."""

import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from header_wire import (Invalid, MAX_BODY, NO_STORE, b64, check_content, one, require,
                         sign_response, unpack, verify_request)
from provider import CHARGE_PATH, ORIGIN, STATUS_PATH, Provider, audit_outcome, reset_audit

RESOURCE_KEY = "resource"
WIRE_CLI = Path(__file__).with_name("wire.mjs")
STATUS_FIELDS = ("content-type", "content-digest", "signature-input", "signature")


def wire_reply(status, headers, body):
    return {"status": status, "headers": headers, "body": b64(body)}


def status_request(method, headers, body):
    require(method == "POST" and "http6-authority" not in headers, "invalid status request")
    check_content(headers, body)
    lines = [f"POST {STATUS_PATH} HTTP/1.1", "Host: " + ORIGIN.removeprefix("https://")]
    lines.extend(f"{name}: {one(headers, name)}" for name in STATUS_FIELDS)
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def status_reply(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    first, *lines = head.decode("ascii").split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines)
    headers.pop("Content-Length")
    return wire_reply(int(first.split()[1]), headers, body)


def node_call(node, mode, source):
    result = subprocess.run([node, str(WIRE_CLI), mode], input=json.dumps(source) + "\n",
                            capture_output=True, text=True, timeout=5, check=True)
    return json.loads(result.stdout)


def node_verifier(provider, node, method, target, headers, body, now):
    keys = {kid: {name: key[name] for name in ("kty", "crv", "x")}
            for kid, key in provider.fixture["keys"].items()}
    source = {"method": method, "target": target, "headers": headers, "body": b64(body),
              "now": now, "publicKeys": keys}
    decision = node_call(node, "verify-request", source)
    require(decision.get("ok") is True, "invalid Node proof")
    return decision["request"]


def node_signer(provider, node, status, body, request, now):
    key = provider.fixture["keys"][RESOURCE_KEY]
    private = {"kty": key["kty"], "crv": key["crv"], "x": key["x"], "d": key["testSeed"]}
    signed = node_call(node, "sign-response", {"status": status, "body": b64(body), "request": request,
                                             "kid": RESOURCE_KEY, "now": now, "privateKey": private})
    if signed.get("ok") is not True:
        raise OSError("Node response signing failed")
    return signed["response"]["headers"]


def handle(provider, message, clock, node=None, *, audit=None):
    reset_audit(audit)
    audit_outcome(audit, "DENIED", "invalid-request")
    method, target, headers = (message[k] for k in ("method", "target", "headers"))
    encoded = message["body"]
    require(isinstance(headers, dict) and isinstance(encoded, str) and len(encoded) <= 4 * ((MAX_BODY + 2) // 3),
            "invalid transport input")
    body = unpack(encoded)
    now = clock()
    if target == ORIGIN + STATUS_PATH:
        reason = "invalid-proof" if all(field in headers for field in STATUS_FIELDS) else "missing-proof"
        audit_outcome(audit, "DENIED", reason)
        return status_reply(provider.status(status_request(method, headers, body), now, audit=audit))
    audit_outcome(audit, "DENIED", "unsupported-route")
    require(target == ORIGIN + CHARGE_PATH, "invalid route")
    fields = (*STATUS_FIELDS, "http6-authority")
    reason = "invalid-proof" if all(field in headers for field in fields) else "missing-proof"
    audit_outcome(audit, "DENIED", reason)
    if node is None:
        request = verify_request(provider.binding, method, target, headers, body, now)
    else:
        request = node_verifier(provider, node, method, target, headers, body, now)
    status, response_body = provider.charge(request, body, clock(), audit=audit)
    now = clock()
    if node is None:
        response_headers = sign_response(provider.binding, status, response_body, request, RESOURCE_KEY, now)["headers"]
    else:
        response_headers = node_signer(provider, node, status, response_body, request, now)
    return wire_reply(status, {name: value[0] for name, value in response_headers.items()}, response_body)


def respond(provider, message, clock, node=None, *, audit=None):
    """Return the worker's wire response with optional local receiver diagnostics."""
    try:
        return handle(provider, message, clock, node, audit=audit)
    except (Invalid, UnicodeError, KeyError, TypeError, ValueError):
        return wire_reply(403, {"Content-Type": "application/json", "Cache-Control": NO_STORE},
                          b'{"error":"request rejected"}')
    except (OSError, sqlite3.Error, subprocess.SubprocessError):
        if audit is not None and audit.get("decision") in {"COMMITTED", "RECONCILED"}:
            audit["details"]["responseAvailable"] = False
        else:
            audit_outcome(audit, "HELD", "authority-unavailable")
        return wire_reply(503, {"Content-Type": "application/json", "Cache-Control": NO_STORE},
                          b'{"error":"verification unavailable"}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--now", type=int, help="fixed Unix time for a loopback fixture run")
    parser.add_argument("--node-verifier", metavar="NODE", help="use Node to verify requests and sign replies")
    args = parser.parse_args()
    provider = Provider(args.state, clock=args.now)

    def clock():
        return args.now if args.now is not None else int(time.time())

    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            message = None
        response = respond(provider, message, clock, args.node_verifier)
        print(json.dumps(response, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
