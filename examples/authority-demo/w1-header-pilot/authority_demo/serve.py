"""Run the local HTTP6 demonstration and its separately listening HTTPS resource."""

import argparse
from contextlib import closing
from http import HTTPStatus
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
import socket
import sqlite3
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock
import time
from uuid import uuid4

HERE = Path(__file__).resolve().parent
PILOT = HERE.parent
sys.path.insert(0, str(PILOT))

from header_wire import TAG, W1_ARTIFACTS, b64, sign_request, unpack, verify_request, verify_response
from provider import CHARGE_PATH, CONTEXT_A, CONTEXT_B, ORIGIN, STATUS_PATH, Provider
from wire import Binding, PROFILE, canonical, digest
from worker import RESOURCE_KEY, STATUS_FIELDS, respond, status_request

HOST = ORIGIN.removeprefix("https://")
CLOCK = 1_800_000_000
STEPS = (
    ("missing-proof", "Send a request without proof"),
    ("over-limit", "Worker A asks for seven credits"),
    ("commit", "Worker A asks for six credits"),
    ("shared-budget", "Worker B asks for six credits"),
    ("replay", "Repeat Worker A’s exact request"),
    ("status", "Ask for the original receipt"),
    ("revoked", "Revoke authority and try four credits"),
)
CHARGES = {
    "over-limit": (CONTEXT_A, "a1", 7, "record-over-limit", "over-limit-a"),
    "commit": (CONTEXT_A, "a1", 6, "record-charge-a", "charge-a"),
    "shared-budget": (CONTEXT_B, "b1", 6, "record-charge-b", "charge-b"),
    "revoked": (CONTEXT_A, "a1", 4, "record-revoked", "revoked-a"),
}
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/copy-check.js": ("copy-check.js", "text/javascript; charset=utf-8"),
}


def observer(state, limit):
    """Observe committed effects directly, without using the resource or a response claim."""
    with closing(sqlite3.connect(state.resolve().as_uri() + "?mode=ro", uri=True)) as database:
        database.row_factory = sqlite3.Row
        database.execute("BEGIN")
        rows = database.execute("SELECT op AS operation, units, holder, receipt FROM charges ORDER BY op")
        charges = [dict(row) for row in rows]
        revoked = bool(database.execute("SELECT revoked FROM policy WHERE id = 1").fetchone()[0])
    charged = sum(row["units"] for row in charges)
    return {"balance": limit - charged, "charged": charged, "count": len(charges),
            "charges": charges, "revoked": revoked}


def resource_worker(folder):
    """Bridge the stock TLS transport to the pilot worker, with operator evidence on a separate channel."""
    resource = Provider(folder / "resource.sqlite", clock=CLOCK)
    ready = folder / "approval.tmp"
    ready.write_text(json.dumps(resource.approval_evidence()))
    ready.replace(folder / "approval.json")
    with (folder / "receiver.jsonl").open("a", encoding="utf-8") as operator_log:
        for line in sys.stdin:
            audit = {}
            response = respond(resource, json.loads(line), lambda: CLOCK, audit=audit)
            operator_log.write(json.dumps(audit, separators=(",", ":")) + "\n")
            operator_log.flush()
            print(json.dumps(response, separators=(",", ":")), flush=True)


def trust_binding():
    directory = W1_ARTIFACTS / "schemas/w1-vectors"
    fixture = json.loads((directory / "fixtures.json").read_bytes())
    return Binding(fixture, json.loads((directory / "schema.json").read_bytes()))


def wait_for_resource(process, folder):
    with DefaultSelector() as selector:
        selector.register(process.stdout, EVENT_READ)
        if not selector.select(timeout=12):
            raise RuntimeError("HTTPS transport did not announce its address")
        address = json.loads(process.stdout.readline())["address"]
    host, port = address.rsplit(":", 1)
    if host != "127.0.0.1":
        raise RuntimeError("Resource transport must use IPv4 loopback")
    for _ in range(100):
        if (folder / "approval.json").exists():
            return int(port)
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError("HTTPS resource did not load the synthetic approval")


class LocalHTTPSConnection(HTTPSConnection):
    def connect(self):
        self.sock = self._context.wrap_socket(
            socket.create_connection(("127.0.0.1", self.port), timeout=self.timeout),
            server_hostname=self.host,
        )


def raw_message(value, *, request=False):
    fields = value["headers"]
    body = unpack(value["body"])
    if request:
        return status_request(value["method"], fields, body)
    status = value["status"]
    lines = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}", "Cache-Control: " + fields["cache-control"][0]]
    lines.extend(f"{name}: {fields[name][0]}" for name in STATUS_FIELDS)
    lines.append("Content-Length: " + str(len(body)))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def charge_request(binding, step):
    ctx, kid, units, record, operation = CHARGES[step]
    signed = sign_request(binding, ORIGIN + CHARGE_PATH, canonical({"units": units}), ctx, record, operation, kid, CLOCK)
    return {"target": signed["target"], "method": "POST", "headers": signed["headers"], "body": b64(signed["body"])}


def inquiry(binding, approval):
    context = approval["contexts"][CONTEXT_A]
    terms = binding.open_token(context["chain"][-1], "grant")["terms"]
    intent = {name: terms[name] for name in ("root", "service", "account", "project", "purpose")}
    intent.update(action="charge", units=6)
    request = {
        "p": PROFILE, "mode": "lookup", "record": "record-status", "op": "charge-a",
        "holder": terms["holder"], "key": terms["key"], "gen": terms["gen"], "intent": intent,
        "chain": context["chain"], "appraisal": context["appraisal"],
    }
    raw, _ = binding.build(request, CLOCK, context["kid"], path=STATUS_PATH)
    head, _, body = raw.partition(b"\r\n\r\n")
    headers = dict(line.split(": ", 1) for line in head.decode("ascii").split("\r\n")[1:])
    return {"target": ORIGIN + STATUS_PATH, "method": "POST",
            "headers": {k.lower(): [v] for k, v in headers.items() if k.lower() != "host"}, "body": b64(body)}


class DemoRun:
    def __init__(self, transport, folder):
        self.identifier = uuid4().hex
        self.folder = folder / self.identifier
        self.folder.mkdir(mode=0o700)
        self.database = self.folder / "resource.sqlite"
        self.events = []
        self.binding = trust_binding()
        cert, key = self.folder / "resource.pem", self.folder / "resource.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
            "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
            "-out", str(cert), "-keyout", str(key),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
        self.tls = ssl.create_default_context(cafile=str(cert))
        self.tls.minimum_version = self.tls.maximum_version = ssl.TLSVersion.TLSv1_3
        self.tls.set_alpn_protocols(["http/1.1"])
        self.process = subprocess.Popen([
            str(transport), "-listen", "127.0.0.1:0", "-authority", HOST,
            "-cert", str(cert), "-key", str(key), "--",
            sys.executable, "-B", str(__file__), "--worker", str(self.folder),
        ], stdout=subprocess.PIPE, text=True)
        try:
            self.port = wait_for_resource(self.process, self.folder)
            self.signed = json.loads((self.folder / "approval.json").read_bytes())
            approval = self.binding.open_token(self.signed["approval"], "approval")
            root = self.binding.open_token(self.signed["root"], "root")
            terms = root["terms"]
            self.approval = {field: terms[field] for field in ("project", "service", "purpose", "account", "budget", "limit", "root")}
            self.approval.update(subject=approval["subject"], issuer=self.binding.f["signers"]["root"], workers=[])
            for context in self.signed["contexts"].values():
                leaf = self.binding.open_token(context["chain"][-1], "grant")["terms"]
                self.approval["workers"].append({
                    "holder": leaf["holder"], "key": leaf["key"], "generation": leaf["gen"],
                    "grant": leaf["id"], "per": leaf["per"], "actions": leaf["actions"],
                })
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=4)
        self.process.stdout.close()

    def snapshot(self):
        return observer(self.database, self.approval["limit"])

    def state(self, *, export=False):
        next_step = STEPS[len(self.events)] if len(self.events) < len(STEPS) else None
        result = {
            "profile": TAG, "runId": self.identifier, "clock": CLOCK, "approval": self.approval,
            "events": self.events, "ledger": self.snapshot(), "complete": next_step is None,
            "next": {"key": next_step[0], "label": next_step[1]} if next_step else None,
        }
        if export:
            result["signedApproval"] = self.signed
        else:
            result["approvalEvidence"] = self.signed
        return result

    def exchange(self, request):
        connection = LocalHTTPSConnection(HOST, self.port, timeout=5, context=self.tls)
        try:
            body = unpack(request["body"])
            connection.putrequest(request["method"], request["target"].removeprefix(ORIGIN),
                                  skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", HOST)
            for name, values in request["headers"].items():
                for value in values:
                    connection.putheader(name, value)
            if "content-length" not in request["headers"]:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            tls_version = connection.sock.version()
            reply = connection.getresponse()
            protocol = {11: "1.1"}[reply.version]
            headers = {}
            for name, value in reply.getheaders():
                headers.setdefault(name.lower(), []).append(value)
            return ({"status": reply.status, "headers": headers, "body": b64(reply.read())},
                    {"tls": tls_version, "http": protocol})
        finally:
            connection.close()

    def step(self):
        position = len(self.events)
        if position == len(STEPS):
            raise ValueError("The run is complete")
        step, title = STEPS[position]
        if step == "revoked":
            Provider(self.database, clock=CLOCK).set_policy(revoked=True)
        before = self.snapshot()
        if step == "missing-proof":
            request = {"target": ORIGIN + CHARGE_PATH, "method": "POST",
                       "headers": {"content-type": ["application/json"]}, "body": b64(canonical({"units": 6}))}
        elif step == "replay":
            request = next(item["request"] for item in self.events if item["step"] == "commit")
        elif step == "status":
            request = inquiry(self.binding, self.signed)
        else:
            request = charge_request(self.binding, step)
        response, transport = self.exchange(request)
        logs = (self.folder / "receiver.jsonl").read_text().splitlines()
        if len(logs) != position + 1:
            raise RuntimeError("Unexpected request at the isolated demo resource")
        audit = json.loads(logs[-1])
        after = self.snapshot()
        proof = {"response": False, "receipt": False}
        evidence = {}
        if step == "status":
            checked_request = self.binding.receive(raw_message(request, request=True), CLOCK)
            checked_response = self.binding.receive(raw_message(response), CLOCK, request=checked_request)
            receipt = checked_response.body["evidence"]
            proof = {"response": True, "receipt": bool(receipt and receipt == before["charges"][0]["receipt"])}
            evidence = {"originalReceipt": receipt, "requestRef": checked_response.body["requestRef"],
                        "record": checked_request.body["record"], "operation": checked_request.body["op"]}
        elif step != "missing-proof":
            verified = verify_request(self.binding, request["method"], request["target"], request["headers"],
                                      unpack(request["body"]), CLOCK)
            verify_response(self.binding, response["status"], response["headers"],
                            unpack(response["body"]), verified, RESOURCE_KEY, CLOCK)
            proof["response"] = True
            evidence.update(record=verified["record"], operation=verified["op"])
            if step == "commit" and after["charges"]:
                receipt = after["charges"][0]["receipt"]
                outcome = self.binding.open_token(receipt, "outcome")
                intent = audit["intent"]
                proof["receipt"] = (
                    outcome["op"] == verified["op"] and outcome["holder"] == audit["caller"]["holder"] and
                    outcome["intentHash"] == digest(canonical(intent)) and
                    all(outcome[field] == intent[field] for field in ("root", "service", "account", "project", "units"))
                )
                evidence["originalReceipt"] = receipt
        self.events.append({
            "step": step, "title": title, "request": request, "response": response, "audit": audit,
            "effect": {"before": before, "after": after}, "verification": proof,
            "evidence": evidence, "transport": transport,
        })


class Operator:
    def __init__(self, transport, folder):
        self.transport = transport
        self.folder = folder
        self.current = None
        self.lock = Lock()

    def new(self):
        candidate = DemoRun(self.transport, self.folder)
        self.close()
        self.current = candidate
        return candidate

    def close(self):
        if self.current is not None:
            self.current.close()
            self.current = None

    def state(self):
        if self.current:
            return self.current.state()
        return {"runId": None, "approval": None, "ledger": None, "events": [], "next": None, "complete": False}


class BrowserHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def check_host(self):
        return self.headers.get_all("Host") == [f"127.0.0.1:{self.server.server_port}"]

    def send(self, status, body, media, *, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def json(self, status, fields, *, filename=None):
        self.send(status, json.dumps(fields, indent=2).encode(), "application/json; charset=utf-8", filename=filename)

    def do_GET(self):
        if not self.check_host():
            return self.json(403, {"error": "Use the loopback address shown in the terminal"})
        if self.path in ASSETS:
            filename, media = ASSETS[self.path]
            return self.send(200, (HERE / filename).read_bytes(), media)
        with self.server.operator.lock:
            if self.path == "/api/state":
                return self.json(200, self.server.operator.state())
            if self.path == "/api/evidence":
                run = self.server.operator.current
                if run is None:
                    return self.json(409, {"error": "Load a synthetic approval first"})
                return self.json(200, run.state(export=True), filename="http6-authority-evidence.json")
        self.json(404, {"error": "Unknown route"})

    def do_POST(self):
        if self.path not in {"/api/run", "/api/step"}:
            return self.json(404, {"error": "Unknown route"})
        origin = "http://127.0.0.1:" + str(self.server.server_port)
        if (not self.check_host() or self.headers.get("Origin") != origin
                or self.headers.get("Content-Type") != "application/json"
                or self.headers.get_all("Content-Length") != ["2"]):
            return self.json(403, {"error": "Use the local browser controls"})
        if self.rfile.read(2) != b"{}":
            return self.json(400, {"error": "Expected an empty JSON object"})
        operator = self.server.operator
        with operator.lock:
            try:
                if self.path == "/api/run":
                    operator.new()
                elif operator.current is None:
                    return self.json(409, {"error": "Load a synthetic approval first"})
                elif len(operator.current.events) == len(STEPS):
                    return self.json(409, {"error": "The run is complete. Download the evidence or start a new run."})
                else:
                    operator.current.step()
                return self.json(200, operator.state())
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                print(f"Demo run stopped: {error}", file=sys.stderr, flush=True)
                operator.close()
                return self.json(503, {"error": "The demo stopped. Start a fresh run to continue."})

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", type=Path, help="existing compiled transport, otherwise build the pinned Go module")
    parser.add_argument("--port", type=int, default=4330, help="browser loopback port, use 0 for an available port")
    parser.add_argument("--record", type=Path, help="run all requests once and write a new evidence JSON file")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        resource_worker(args.worker)
        return
    with TemporaryDirectory(prefix="http6-demo-run-") as directory:
        folder = Path(directory)
        transport = args.transport.resolve() if args.transport else folder / "transport"
        if not args.transport:
            subprocess.run(["go", "build", "-mod=readonly", "-o", str(transport), "."], cwd=PILOT / "transport", check=True)
        operator = Operator(transport, folder)
        try:
            if args.record:
                if args.record.exists():
                    parser.error("recording path already exists")
                run = operator.new()
                for _ in STEPS:
                    run.step()
                with args.record.open("x", encoding="utf-8") as output:
                    json.dump(run.state(export=True), output, indent=2)
                    output.write("\n")
                return
            with ThreadingHTTPServer(("127.0.0.1", args.port), BrowserHandler) as server:
                server.operator = operator
                print(f"HTTP6 demo at http://127.0.0.1:{server.server_port}/", flush=True)
                server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            operator.close()


if __name__ == "__main__":
    main()
