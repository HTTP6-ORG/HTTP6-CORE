"""Serve the fixed HTTP6 browser demonstration from a single WSGI worker."""

import atexit
from collections import deque
from dataclasses import dataclass, field
from http import HTTPStatus
from http.client import HTTPException
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from time import monotonic
from urllib.parse import urlsplit

from serve import ASSETS, HERE, STEPS, DemoRun


LOG = logging.getLogger(__name__)
EMPTY = {"runId": None, "approval": None, "ledger": None, "events": [], "next": None, "complete": False}
SESSION_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
PUBLIC_ROUTES = {"/api/state": "GET", "/api/evidence": "GET", "/api/run": "POST", "/api/step": "POST"}
RUN_ERRORS = (OSError, RuntimeError, ValueError, LookupError, TypeError, HTTPException,
              sqlite3.Error, subprocess.SubprocessError)


def positive_setting(name, default, maximum):
    value = int(os.environ.get(f"HTTP6_DEMO_{name}", str(default)))
    if not 1 <= value <= maximum:
        raise ValueError(f"HTTP6_DEMO_{name} must be between 1 and {maximum}")
    return value


def public_origin(value):
    parsed = urlsplit(value)
    loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if (not parsed.hostname or parsed.netloc.endswith(":") or parsed.username is not None
            or parsed.path or parsed.query or parsed.fragment
            or parsed.netloc != parsed.netloc.lower() or value != f"{parsed.scheme}://{parsed.netloc}"
            or parsed.port == {"http": 80, "https": 443}.get(parsed.scheme, 0)
            or (parsed.scheme != "https" and not (parsed.scheme == "http" and loopback))):
        raise ValueError("HTTP6_DEMO_ORIGIN must be a canonical HTTPS origin or a loopback HTTP origin")
    return parsed


@dataclass
class Session:
    folder: Path
    started: float
    accessed: float
    run: DemoRun | None = None
    completed: bool = False
    closing: bool = False
    lock: Lock = field(default_factory=Lock)


class HostedDemo:
    def __init__(self, origin, transport, max_runs, idle_seconds, max_age_seconds, starts_per_minute):
        self.origin = public_origin(origin)
        self.transport = transport.resolve(strict=True)
        if not self.transport.is_file() or not os.access(self.transport, os.X_OK):
            raise ValueError("HTTP6_DEMO_TRANSPORT must point to an executable file")
        self.max_runs = max_runs
        self.idle_seconds = idle_seconds
        self.max_age_seconds = max_age_seconds
        self.starts_per_minute = starts_per_minute
        self.cookie_name = "__Host-http6-demo" if self.origin.scheme == "https" else "http6-demo-local"
        self.assets = {route: ((HERE / name).read_bytes(), media) for route, (name, media) in ASSETS.items()}
        self.workspace = TemporaryDirectory(prefix="http6-hosted-")
        self.sessions = {}
        self.starts = deque()
        self.lock = Lock()
        self.stop = Event()
        self.janitor = Thread(target=self.reap, name="http6-demo-janitor", daemon=True)
        self.janitor.start()

    def set_cookie(self, token):
        secure = "; Secure" if self.origin.scheme == "https" else ""
        age = self.max_age_seconds if token else 0
        return ("Set-Cookie", f"{self.cookie_name}={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict{secure}")

    def cookie_token(self, environ):
        header = environ.get("HTTP_COOKIE", "")
        if len(header) > 4096:
            return ""
        values = [part.partition("=")[2] for part in header.split(";")
                  if part.partition("=")[0].strip() == self.cookie_name]
        return values[0] if len(values) == 1 and SESSION_TOKEN.fullmatch(values[0]) else ""

    def expired(self, session, now):
        return now - session.accessed >= self.idle_seconds or now - session.started >= self.max_age_seconds

    def checkout(self, token):
        with self.lock:
            session = self.sessions.get(token)
            if session is None or session.closing or self.expired(session, monotonic()):
                return None, False
            if not session.lock.acquire(blocking=False):
                return None, True
            session.accessed = monotonic()
            return session, False

    def reserve_start(self, token, session):
        with self.lock:
            now = monotonic()
            while self.starts and now - self.starts[0] >= 60:
                self.starts.popleft()
            if self.stop.is_set() or (session is None and len(self.sessions) >= self.max_runs):
                return token, session, 503
            if len(self.starts) >= self.starts_per_minute or (session is not None and now - session.started < 3):
                return token, session, 429
            self.starts.append(now)
            if session is None:
                token = secrets.token_urlsafe(32)
                folder = Path(self.workspace.name) / secrets.token_hex(16)
                session = Session(folder, now, now)
                session.lock.acquire()
                self.sessions[token] = session
            return token, session, 200

    @staticmethod
    def clear_session(session):
        if session.run is not None:
            session.run.close()
            session.run = None
        if session.folder.exists():
            shutil.rmtree(session.folder)

    def discard(self, token, session):
        with self.lock:
            session.closing = True
        try:
            self.clear_session(session)
        except RUN_ERRORS:
            LOG.warning("Demo session cleanup will be retried", exc_info=True)
        else:
            with self.lock:
                self.sessions.pop(token, None)

    def reap(self):
        while not self.stop.wait(1):
            with self.lock:
                now = monotonic()
                expired = [(token, session) for token, session in self.sessions.items()
                           if (session.closing or self.expired(session, now)) and session.lock.acquire(blocking=False)]
            for token, session in expired:
                try:
                    self.discard(token, session)
                finally:
                    session.lock.release()

    def close(self):
        self.stop.set()
        self.janitor.join()
        with self.lock:
            sessions = tuple(self.sessions.items())
        for token, session in sessions:
            with session.lock:
                self.discard(token, session)
        self.workspace.cleanup()

    def run_action(self, token, session):
        token, session, code = self.reserve_start(token, session)
        try:
            if code == 429:
                return code, {"error": "Demo runs were requested too quickly. Try again shortly."}, [("Retry-After", "10")]
            if code == 503:
                return code, {"error": "Demo capacity is temporarily full. Try again shortly."}, [("Retry-After", "15")]
            self.clear_session(session)
            session.folder.mkdir(mode=0o700)
            session.run = DemoRun(self.transport, session.folder)
            session.started = session.accessed = monotonic()
            session.completed = False
            return 200, session.run.state(), [self.set_cookie(token)]
        except RUN_ERRORS:
            return self.failed_run(token, session)
        finally:
            if session is not None:
                session.lock.release()

    def failed_run(self, token, session):
        LOG.error("Demo run stopped", exc_info=True)
        self.discard(token, session)
        return 503, {"error": "The run stopped. Load a fresh demo approval."}, [self.set_cookie("")]

    def api(self, path, environ):
        token = self.cookie_token(environ)
        session, busy = self.checkout(token)
        if busy:
            return 409, {"error": "This run is handling another request."}, []
        if path == "/api/run":
            return self.run_action(token, session)
        if session is None:
            if path == "/api/state":
                return 200, EMPTY, [self.set_cookie("")] if token else []
            return 409, {"error": "Load a fresh demo approval first."}, []
        try:
            run = session.run
            if run is None:
                return 409, {"error": "Load a fresh demo approval first."}, []
            if path == "/api/evidence":
                return 200, run.state(export=True), [("Content-Disposition", 'attachment; filename="http6-authority-evidence.json"')]
            if path == "/api/step":
                if environ.get("HTTP_IF_MATCH") != f'"{run.identifier}-{len(run.events)}"':
                    return 409, {"error": "The run state changed. Reload the demo state before sending a request."}, []
                if session.completed:
                    return 409, {"error": "The run is complete."}, []
                run.step()
                if len(run.events) == len(STEPS):
                    run.close()
                    session.completed = True
            return 200, run.state(), []
        except RUN_ERRORS:
            return self.failed_run(token, session)
        finally:
            session.lock.release()

    @staticmethod
    def response(start, code, body, media, extras=(), *, head=False):
        reason = HTTPStatus(code).phrase
        start(f"{code} {reason}", [("Content-Type", media), ("Content-Length", str(len(body))),
                                   ("Cache-Control", "private, no-store"), ("X-Content-Type-Options", "nosniff"),
                                   ("Referrer-Policy", "no-referrer"),
                                   ("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'"),
                                   *extras])
        return [b"" if head else body]

    def json(self, start, code, data, extras=()):
        return self.response(start, code, json.dumps(data, separators=(",", ":")).encode(), "application/json", extras)

    def __call__(self, environ, start):
        path, method = environ["PATH_INFO"], environ["REQUEST_METHOD"]
        if path == "/healthz" and method in {"GET", "HEAD"}:
            code = 503 if self.stop.is_set() else 200
            return self.response(start, code, b"ready\n" if code == 200 else b"stopping\n", "text/plain", head=method == "HEAD")
        if environ.get("HTTP_HOST") != self.origin.netloc:
            return self.json(start, 403, {"error": "Unknown demo origin."})
        if path in self.assets and method in {"GET", "HEAD"}:
            body, media = self.assets[path]
            return self.response(start, 200, body, media, head=method == "HEAD")
        expected = PUBLIC_ROUTES.get(path)
        if not expected or environ.get("QUERY_STRING"):
            return self.json(start, 404, {"error": "Unknown demo route."})
        if method != expected:
            return self.json(start, 405, {"error": "Method not allowed."}, [("Allow", expected)])
        if method == "POST":
            if (environ.get("HTTP_ORIGIN") != self.origin.geturl()
                    or environ.get("HTTP_SEC_FETCH_SITE", "same-origin") != "same-origin"):
                return self.json(start, 403, {"error": "Use the same-origin demo controls."})
            if (environ.get("CONTENT_TYPE") != "application/json" or environ.get("CONTENT_LENGTH") != "2"
                    or environ.get("HTTP_TRANSFER_ENCODING") or environ["wsgi.input"].read(2) != b"{}"):
                return self.json(start, 400, {"error": "Expected the demo control request."})
        return self.json(start, *self.api(path, environ))


def create_app():
    app = HostedDemo(os.environ["HTTP6_DEMO_ORIGIN"], Path(os.environ["HTTP6_DEMO_TRANSPORT"]),
                     positive_setting("MAX_RUNS", 4, 16), positive_setting("IDLE_SECONDS", 300, 3600),
                     positive_setting("MAX_AGE_SECONDS", 900, 7200), positive_setting("STARTS_PER_MINUTE", 8, 120))
    atexit.register(app.close)
    return app


if __name__ == "__main__":
    from socketserver import ThreadingMixIn
    from wsgiref.simple_server import WSGIServer, make_server

    class LocalServer(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    app = create_app()
    if app.origin.scheme != "http" or app.origin.hostname != "127.0.0.1" or not app.origin.port:
        raise SystemExit("Use Gunicorn for the hosted WSGI app. The test runner accepts http://127.0.0.1:PORT.")
    with make_server("127.0.0.1", app.origin.port, app, server_class=LocalServer) as server:
        server.serve_forever()
