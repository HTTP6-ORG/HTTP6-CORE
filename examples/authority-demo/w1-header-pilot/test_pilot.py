"""Exercise the two wire peers, the durable charge, and the optional live TLS matrix."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from header_wire import Invalid, b64, one, sign_request, unpack, verify_response
from provider import CHARGE_PATH, CONTEXT_A, CONTEXT_B, ORIGIN, Provider
from worker import STATUS_FIELDS, STATUS_PATH, handle

NOW = 1_800_000_000
BODY = b'{ "units" : 6 }'
TARGET = ORIGIN + CHARGE_PATH
HERE = Path(__file__).resolve().parent
HOST = ORIGIN.removeprefix("https://")
RESOURCE_KEY = "resource"
VERSIONS = {"1.1": "--http1.1", "2": "--http2", "3": "--http3-only"}


def node(mode, message):
    result = subprocess.run(["node", str(HERE / "wire.mjs"), mode], input=json.dumps(message) + "\n",
                            text=True, capture_output=True, timeout=10, check=True)
    return json.loads(result.stdout)


def jwk(provider, kid, private=False):
    key = provider.fixture["keys"][kid]
    result = {field: key[field] for field in ("kty", "crv", "x")}
    if private:
        result["d"] = key["testSeed"]
    return result


def make_request(provider, client, record, op="order-7", body=BODY, ctx=CONTEXT_A, kid="a1"):
    if client == "python":
        return sign_request(provider.binding, TARGET, body, ctx, record, op, kid, NOW)
    made = node("sign-request", {"target": TARGET, "body": b64(body), "ctx": ctx, "record": record,
                                 "op": op, "kid": kid, "now": NOW, "privateKey": jwk(provider, kid, True)})
    assert made["ok"], made
    result = made["request"]
    result["body"] = unpack(result["body"])
    return result


def transport_message(request):
    return {"method": request["method"], "target": request["target"], "headers": request["headers"],
            "body": b64(request["body"])}


def check_response(provider, client, request, status, headers, body):
    if client == "python":
        try:
            verify_response(provider.binding, status, headers, body, request, RESOURCE_KEY, NOW)
        except Invalid:
            return False
        return True
    meta = {k: v for k, v in request.items() if k not in {"headers", "body"}}
    return node("verify-response", {"status": status, "headers": headers, "body": b64(body), "request": meta,
                                    "now": NOW, "kid": RESOURCE_KEY,
                                    "publicKey": jwk(provider, RESOURCE_KEY)})["ok"]


def local_exchange(provider, server, request):
    try:
        response = handle(provider, transport_message(request), lambda: NOW, "node" if server == "node" else None)
    except Invalid:
        return 403, {}, b""
    return response["status"], {name.lower(): [value] for name, value in response["headers"].items()}, unpack(response["body"])


def verify_w1_receipt(provider, request_raw, response):
    status, headers, body = response
    assert status == 200
    lines = ["HTTP/1.1 200 OK", f'cache-control: {one(headers, "cache-control")}']
    lines.extend(f"{name}: {one(headers, name)}" for name in STATUS_FIELDS)
    lines.append(f"content-length: {len(body)}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
    inquiry = provider.binding.receive(request_raw, NOW)
    received = provider.binding.receive(raw, NOW, request=inquiry).body
    assert received["code"] == "RECONCILED"
    outcome = provider.binding.open_token(received["evidence"], "outcome")
    assert (outcome["op"], outcome["units"]) == ("order-7", 6)
    return received["evidence"]


def run_scenario(provider, client, exchange, strip=None, lose=None):
    original = make_request(provider, client, "record-first")
    missing = copy.deepcopy(original)
    del missing["headers"]["http6-authority"]
    tampered_header = copy.deepcopy(original)
    tampered_header["headers"]["http6-authority"][0] = original["authority"].replace("order-7", "order-8")
    duplicate_member = copy.deepcopy(original)
    duplicate_member["headers"]["http6-authority"][0] += ', op="forged"'
    duplicate = copy.deepcopy(original)
    duplicate["headers"]["signature"].extend(original["headers"]["signature"])
    bad_context = make_request(provider, client, "wrong-context", ctx=CONTEXT_B)
    invalid_json = make_request(provider, client, "bad-json", body=b'{"units":1,"units":6}')
    for bad in (missing, tampered_header, duplicate_member, duplicate, dict(original, body=b'{"units":5}'),
                bad_context, invalid_json):
        assert exchange(bad)[0] in (400, 403), "invalid charge succeeded"
    early = copy.deepcopy(original)
    early["headers"]["early-data"] = ["1"]
    assert exchange(early)[0] in (403, 425), "early-data request reached the charge ledger"
    if strip:
        assert strip(original)[0] in (400, 403), "proxy stripping bypassed verification"
    assert provider.snapshot()["charges"] == [], "invalid request reached the charge ledger"

    if lose:
        lose(original)
        assert provider.snapshot()["charges"] == [("order-7", 6)], "lost reply preceded commitment"
    else:
        first = exchange(original)
        assert first[0] == 200 and json.loads(first[2]) == {"charged": 6}, first
        assert check_response(provider, client, original, *first)

    replay = exchange(original)
    assert replay[0] == 409 and check_response(provider, client, original, *replay)
    retry = make_request(provider, client, "record-retry")
    retried = exchange(retry)
    assert retried[0] == 200 and json.loads(retried[2]) == {"charged": 6}, retried
    assert check_response(provider, client, retry, *retried)
    assert not check_response(provider, client, original, *retried), "reply matched the wrong request"
    assert exchange(make_request(provider, client, "record-conflict", body=b'{"units":5}'))[0] == 409

    receipts = []
    for record in ("record-status", "record-status-again"):
        raw = provider.status_request("order-7", 6, NOW, record=record)
        head, _, body = raw.partition(b"\r\n\r\n")
        fields = dict(line.split(": ", 1) for line in head.decode("ascii").split("\r\n")[1:])
        inquiry = {"method": "POST", "target": ORIGIN + STATUS_PATH, "body": body,
                   "headers": {name.lower(): [value] for name, value in fields.items() if name.lower() != "host"}}
        receipts.append(verify_w1_receipt(provider, raw, exchange(inquiry)))
    assert receipts[0] == receipts[1]
    assert provider.snapshot()["charges"] == [("order-7", 6)]
    assert provider.snapshot()["used"] == 6


def offline(root):
    for client, server in (("node", "python"), ("python", "node")):
        provider = Provider(root / f"offline-{server}", clock=NOW)
        run_scenario(provider, client, lambda q: local_exchange(provider, server, q))
    path = root / "offline-race"
    provider = Provider(path, clock=NOW)
    requests = [make_request(provider, "python", f"race-record-{i}", op=f"race-order-{i}") for i in range(2)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda q: local_exchange(provider, "python", q)[0], requests))
    assert sorted(statuses) == [200, 409], statuses
    reopened = Provider(path, clock=NOW)
    charge, = reopened.snapshot()["charges"]
    assert charge[1] == 6 and reopened.snapshot()["used"] == 6
    assert local_exchange(reopened, "python", make_request(reopened, "python", "after-restart", op=charge[0]))[0] == 200
    reopened.set_policy(revoked=True)
    assert local_exchange(reopened, "python", make_request(reopened, "python", "after-revocation", op=charge[0]))[0] == 403
    print("PASS reciprocal wire exchange, durable restart, shared-budget race, and enforced revocation", flush=True)


def certificate(root, name):
    cert, key = root / f"{name}.pem", root / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
                    "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                    "-out", str(cert), "-keyout", str(key)], capture_output=True, check=True, timeout=15)
    return cert, key


@contextmanager
def listener(binary, tls, *args):
    cert, key = tls
    command = [str(binary), "-listen", "127.0.0.1:0", "-authority", HOST, "-cert", str(cert), "-key", str(key), *args]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as child:
        try:
            ready = json.loads(child.stdout.readline())
            yield ready["address"]
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def curl_exchange(curl, address, cert, version, request, *, drop=False):
    with TemporaryDirectory(prefix="http6-reply-") as tmp:
        reply, fields = Path(tmp) / "body", Path(tmp) / "headers"
        command = [str(curl), "--silent", "--show-error", "--noproxy", "*", "--tlsv1.3", "--tls-max", "1.3",
                   VERSIONS[version], "--cacert", str(cert), "--connect-to", f"{HOST}:443:{address}",
                   "--max-time", "8", "--request", request["method"], "--data-binary", "@-",
                   "--dump-header", str(fields), "--output", str(reply), "--write-out", "%{http_version} %{http_code}"]
        for name, values in request["headers"].items():
            for value in values:
                command.extend(("--header", f"{name}: {value}"))
        response = subprocess.run(command + [request["target"]], input=request["body"], capture_output=True, timeout=10)
        public_version, status = response.stdout.decode("ascii").split()
        if drop:
            assert response.returncode != 0 and (status == "000" or int(status) < 200), response
            return None
        assert response.returncode == 0, response.stderr.decode("utf-8", errors="replace")
        assert public_version == version, (public_version, version)
        headers = {}
        for line in fields.read_text("ascii").splitlines():
            if line.startswith("HTTP/"):
                headers = {}
            elif line:
                name, value = line.split(":", 1)
                headers.setdefault(name.lower(), []).append(value.strip(" \t"))
        return int(status), headers, reply.read_bytes()


def live(root, binary, curl):
    origin_tls, proxy_tls = certificate(root, "origin"), certificate(root, "proxy")
    for version in VERSIONS:
        for client, server in (("node", "python"), ("python", "node")):
            for route in ("direct", "proxy"):
                state = root / f"{version}-{client}-{route}"
                # Initialize a fresh store before the worker starts. The observer reopens that same store.
                provider = Provider(state, clock=NOW)
                worker = ["--", sys.executable, "-B", "-u", str(HERE / "worker.py"), "--state", str(state),
                          "--now", str(NOW)]
                if server == "node":
                    worker.extend(("--node-verifier", shutil.which("node")))
                with ExitStack() as stack:
                    upstream = stack.enter_context(listener(binary, origin_tls, *worker))
                    cert = origin_tls[0]
                    strip = lose = None
                    address = upstream
                    if route == "proxy":
                        options = ("-upstream", "https://" + upstream, "-upstream-ca", str(origin_tls[0]))
                        cert = proxy_tls[0]
                        address = stack.enter_context(listener(binary, proxy_tls, *options))
                        stripped = stack.enter_context(listener(binary, proxy_tls, *options, "-strip-authority"))
                        dropping = stack.enter_context(listener(binary, proxy_tls, *options, "-drop-first-charge-reply"))

                        def strip(q):
                            return curl_exchange(curl, stripped, cert, version, q)

                        def lose(q):
                            return curl_exchange(curl, dropping, cert, version, q, drop=True)

                    def exchange(q):
                        return curl_exchange(curl, address, cert, version, q)

                    run_scenario(provider, client, exchange, strip=strip, lose=lose)
                print(f"PASS HTTP/{version} {route}, {client} client to {server} verifier, one durable charge", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", type=Path, help="compiled Go transport for the live TLS matrix")
    parser.add_argument("--curl", default="curl", help="curl binary with HTTP/2 and HTTP/3")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="http6-header-test-") as tmp:
        root = Path(tmp)
        offline(root)
        if args.transport:
            live(root, args.transport.resolve(), args.curl)


if __name__ == "__main__":
    main()
