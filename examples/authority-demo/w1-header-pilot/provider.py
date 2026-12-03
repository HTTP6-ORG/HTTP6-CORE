"""Synthetic W1 authority and durable charge handler for the HTTPS header pilot."""

import copy
import json
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace

from header_wire import W1_ARTIFACTS
from domain import Domain  # noqa: E402
from wire import (  # noqa: E402
    PROFILE,
    Binding,
    Invalid,
    canonical,
    digest,
    no_duplicates,
    require,
)

_VECTORS = W1_ARTIFACTS / "schemas" / "w1-vectors"
ORIGIN = "https://compute.example"
CHARGE_PATH = "/charge"
STATUS_PATH = "/w1/status"
CONTEXT_A = "ctx-a"
CONTEXT_B = "ctx-b"
_MAX_BODY = 65536
_ATOM = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_SCOPE = ("root", "service", "account", "project", "purpose")
_ACTOR = ("holder", "key", "gen")
_ERROR_STATUS = {"DENIED": 403, "REPLAY": 409, "CONFLICT": 409, "BUDGET": 409, "HELD": 503}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (id INTEGER PRIMARY KEY CHECK (id = 1), anchor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS policy (
    id INTEGER PRIMARY KEY CHECK (id = 1), epoch INTEGER NOT NULL, fence INTEGER NOT NULL,
    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
    held INTEGER NOT NULL CHECK (held IN (0, 1)),
    allow_charge INTEGER NOT NULL CHECK (allow_charge IN (0, 1))
);
CREATE TABLE IF NOT EXISTS generation (holder TEXT PRIMARY KEY, gen INTEGER NOT NULL, kid TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, compact TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS admission_evidence (
    id INTEGER PRIMARY KEY CHECK (id = 1), approval TEXT NOT NULL, root TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contexts (id TEXT PRIMARY KEY, kid TEXT NOT NULL, claims TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS records (
    service TEXT NOT NULL, kid TEXT NOT NULL, gen INTEGER NOT NULL, record TEXT NOT NULL,
    PRIMARY KEY (service, kid, gen, record)
);
CREATE TABLE IF NOT EXISTS charges (
    service TEXT NOT NULL, account TEXT NOT NULL, op TEXT NOT NULL, holder TEXT NOT NULL,
    root TEXT NOT NULL, intent_hash TEXT NOT NULL, units INTEGER NOT NULL CHECK (units > 0),
    permit TEXT NOT NULL, receipt TEXT NOT NULL, PRIMARY KEY (service, account, op)
);
"""


class _Authority(Domain):
    """Adapt the W1 fixture authority checks to the pilot's single SQLite store."""

    def __init__(self, fixture, binding):
        self.f = fixture
        self.binding = binding
        self.store = SimpleNamespace(ceiling=fixture["authorityCeiling"])


class _ProvisioningPeer:
    def __init__(self, binding):
        self.binding = binding
        self.objects = {}

    def claim(self, label, kind):
        return self.binding.open_token(self.objects[label], kind)


def _read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=no_duplicates)


def _fixture_peer(fixture, binding, anchor):
    """Reissue public test keys' W1 records at the pilot's persisted clock anchor."""
    peer = _ProvisioningPeer(binding)
    offset = anchor - fixture["clock"]

    def issue(label, **updates):
        entry = fixture["objects"][label]
        claims = copy.deepcopy(entry["claims"])
        for timed in (claims, claims.get("terms", {})):
            for field in ("nbf", "exp"):
                if field in timed:
                    timed[field] += offset
        claims.update(updates)
        peer.objects[label] = binding.token(claims, entry["signer"])
        return claims

    issue("approval")
    root = issue("root", approvalHash=digest(peer.objects["approval"].encode("ascii")))
    issue("join-root", termsHash=digest(canonical(root["terms"])))
    issue("runtime-root")
    for worker in ("a", "b"):
        grant = issue(f"grant-{worker}")
        terms_hash = digest(canonical(grant["terms"]))
        issue(f"join-grant-{worker}", termsHash=terms_hash)
        join_hash = digest(peer.objects[f"join-grant-{worker}"].encode("ascii"))
        issue(f"ask-grant-{worker}", termsHash=terms_hash, joinHash=join_hash)
        issue(f"runtime-{worker}")
    return peer


def _intent(terms, units):
    return {**{field: terms[field] for field in _SCOPE}, "action": "charge", "units": units}


def _charge_units(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= _MAX_BODY, "bad charge body")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError) as err:
        raise Invalid("bad charge JSON") from err
    require(isinstance(data, dict) and set(data) == {"units"}, "bad charge body shape")
    units = data["units"]
    require(type(units) is int and 0 < units <= 2147483647, "bad units")
    return units


def _atom(value):
    return isinstance(value, str) and _ATOM.fullmatch(value) is not None


def reset_audit(audit, *, authenticated=False):
    if audit is not None:
        audit.clear()
        audit.update(
            authenticated=authenticated, authorityVerified=False, caller=None,
            decision="DENIED", reason="invalid-proof", details={},
        )


def audit_outcome(audit, code, reason, **details):
    if audit is not None:
        audit.update(decision=code, reason=reason, details=details)
    return code


class Provider:
    """Authorize one JSON charge operation and serve its W1 commitment receipt."""

    origin = ORIGIN

    def __init__(self, state_path, *, clock=None):
        self.state_path = Path(state_path).resolve()
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self._use_wall_clock = clock is None
        self.fixture = _read_json(_VECTORS / "fixtures.json")
        self.binding = Binding(self.fixture, _read_json(_VECTORS / "schema.json"))
        self._authority = _Authority(self.fixture, self.binding)
        self._initialize(int(time.time()) if clock is None else clock)

    def _connect(self):
        db = sqlite3.connect(self.state_path, isolation_level=None, timeout=15)
        db.row_factory = sqlite3.Row
        return db

    def _decision_time(self, received_at):
        return max(received_at, int(time.time())) if self._use_wall_clock else received_at

    @contextmanager
    def _transaction(self):
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def _initialize(self, clock):
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA)
        with self._transaction() as db:
            previous = db.execute("SELECT anchor FROM metadata WHERE id = 1").fetchone()
            if previous is None:
                require(type(clock) is int and 10 <= clock <= 253402300499, "bad pilot clock")
                self._provision(db, clock)
                self.anchor = clock
            else:
                self.anchor = previous["anchor"]
            self.contexts = {
                row["id"]: json.loads(row["claims"], object_pairs_hook=no_duplicates)
                for row in db.execute("SELECT id, claims FROM contexts")
            }

    def _provision(self, db, clock):
        # W1 admission and delegation consult a provider gate. This isolated gate
        # exists only during trusted synthetic enrollment in the same transaction.
        db.execute("ATTACH DATABASE ':memory:' AS provider")
        db.execute("CREATE TABLE provider.gates (held INTEGER, connected INTEGER)")
        db.execute("INSERT INTO provider.gates VALUES (0, 1)")
        db.execute("INSERT INTO policy VALUES (1, 1, 1, 0, 0, 1)")
        db.executemany("INSERT INTO generation VALUES (?, ?, ?)", self.fixture["generations"])
        peer = _fixture_peer(self.fixture, self.binding, clock)
        self._authority.peer = peer
        admission = {
            "do": "admit", "receipt": "root", "approval": "approval",
            "runtime": "runtime-root", "join": "join-root",
        }
        require(self._authority.issue(db, admission, clock) == "ADMITTED", "pilot admission failed")
        db.execute("INSERT INTO admission_evidence VALUES (1, ?, ?)",
                   (peer.objects["approval"], peer.objects["root"]))
        for worker, context_id in (("a", CONTEXT_A), ("b", CONTEXT_B)):
            grant_name = f"grant-{worker}"
            runtime_name = f"runtime-{worker}"
            delegation = {
                "do": "delegate", "grant": grant_name, "runtime": runtime_name,
                "join": f"join-{grant_name}", "authorization": f"ask-{grant_name}",
            }
            require(self._authority.issue(db, delegation, clock) == "GRANTED", "pilot delegation failed")
            leaf = peer.claim(grant_name, "grant")["terms"]
            evidence = {
                "kid": leaf["key"],
                "chain": [peer.objects["root"], peer.objects[grant_name]],
                "appraisal": peer.objects[runtime_name],
            }
            db.execute(
                "INSERT INTO contexts VALUES (?, ?, ?)",
                (context_id, leaf["key"], canonical(evidence).decode("ascii")),
            )
        db.execute("INSERT INTO metadata VALUES (1, ?)", (clock,))

    def approval_evidence(self):
        """Return the exact synthetic evidence captured by a successful admission."""
        with closing(self._connect()) as db:
            row = db.execute("SELECT approval, root FROM admission_evidence WHERE id = 1").fetchone()
        require(row is not None, "approval evidence unavailable in this pilot state")
        return {"approval": row["approval"], "root": row["root"], "contexts": copy.deepcopy(self.contexts)}

    def _authorized_actor(self, db, chain, appraisal, key, now):
        terms = self._authority.inspect_chain(db, chain, now)[-1]
        require(terms["key"] == key, "wrong signing key for authority")
        checked_appraisal = self._authority.appraisal(db, appraisal, terms, now)
        return terms, checked_appraisal

    def _audit_caller(self, audit, terms, context, intent):
        if audit is not None:
            audit.update(authorityVerified=True, intent=intent, caller={
                "holder": terms["holder"], "key": terms["key"], "generation": terms["gen"],
                "context": context, "grant": terms["id"], "root": terms["root"],
                "issuer": self.fixture["signers"]["root"],
            })

    @staticmethod
    def _record(db, terms, record):
        inserted = db.execute(
            "INSERT OR IGNORE INTO records VALUES (?, ?, ?, ?)",
            (terms["service"], terms["key"], terms["gen"], record),
        )
        return inserted.rowcount == 1

    @staticmethod
    def _prior(db, terms, op, intent_hash, audit):
        prior = db.execute(
            "SELECT * FROM charges WHERE service = ? AND account = ? AND op = ?",
            (terms["service"], terms["account"], op),
        ).fetchone()
        if prior is None:
            return None, None
        if "lookup" not in terms["actions"] or prior["holder"] != terms["holder"] or prior["root"] != terms["root"]:
            return audit_outcome(audit, "DENIED", "lookup-denied"), None
        if prior["intent_hash"] != intent_hash:
            return audit_outcome(audit, "CONFLICT", "operation-conflict"), None
        return "RECONCILED", prior

    @staticmethod
    def _policy_code(policy, audit):
        if policy["held"]:
            return audit_outcome(audit, "HELD", "authority-unavailable")
        if policy["revoked"]:
            return audit_outcome(audit, "DENIED", "revoked")
        return None

    def _commit(self, db, terms, appraisal, policy, op, units, intent_hash, now):
        op_hash = digest(canonical([terms["service"], terms["account"], op]))[:32]
        shared = {
            "p": PROFILE, "op": op, "units": units, "intentHash": intent_hash,
            **{field: terms[field] for field in ("root", "service", "account", "project", "holder", "epoch")},
        }
        permit = {
            **shared, "kind": "permit", "id": f"permit-{op_hash}",
            **{field: terms[field] for field in ("budget", "policy", "key", "gen")},
            "fence": policy["fence"], "iat": now, "exp": min(now + 5, terms["exp"], appraisal["exp"]),
        }
        receipt = {**shared, "kind": "outcome", "row": f"row-{op_hash}", "permit": permit["id"], "at": now}
        self.binding.shape("permit", permit)
        self.binding.shape("outcome", receipt)
        db.execute(
            "INSERT INTO charges VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (terms["service"], terms["account"], op, terms["holder"], terms["root"], intent_hash, units,
             self.binding.token(permit, self.fixture["signers"]["permit"]),
             self.binding.token(receipt, self.fixture["signers"]["outcome"])),
        )

    def _execute(self, db, request, units, now, audit):
        context = db.execute("SELECT kid, claims FROM contexts WHERE id = ?", (request["ctx"],)).fetchone()
        if context is None or context["kid"] != request["kid"]:
            return audit_outcome(audit, "DENIED", "unbound-context"), None
        evidence = json.loads(context["claims"], object_pairs_hook=no_duplicates)
        terms, appraisal = self._authorized_actor(db, evidence["chain"], evidence["appraisal"], request["kid"], now)
        intent = _intent(terms, units)
        self._audit_caller(audit, terms, request["ctx"], intent)
        policy = db.execute("SELECT * FROM policy WHERE id = 1").fetchone()
        code = self._policy_code(policy, audit)
        if code:
            return code, None
        if not self._record(db, terms, request["record"]):
            return audit_outcome(audit, "REPLAY", "replay"), None
        if "charge" not in terms["actions"]:
            return audit_outcome(audit, "DENIED", "action-not-granted"), None
        if units > terms["per"]:
            return audit_outcome(audit, "DENIED", "per-operation-limit", limit=terms["per"], requested=units), None
        if not policy["allow_charge"]:
            return audit_outcome(audit, "DENIED", "local-policy"), None
        intent_hash = digest(canonical(intent))
        code, prior = self._prior(db, terms, request["op"], intent_hash, audit)
        if code:
            return code, prior["units"] if prior is not None else None
        used = db.execute(
            "SELECT COALESCE(SUM(units), 0) FROM charges WHERE service = ? AND account = ?",
            (terms["service"], terms["account"]),
        ).fetchone()[0]
        limit = min(self.fixture["authorityCeiling"], terms["limit"])
        if used + units > limit:
            return audit_outcome(audit, "BUDGET", "shared-budget", limit=limit,
                                 requested=units, available=max(0, limit - used)), None
        self._commit(db, terms, appraisal, policy, request["op"], units, intent_hash, now)
        if audit is not None:
            audit["details"] = {"limit": limit, "requested": units, "available": limit - used - units}
        return "COMMITTED", units

    def charge(self, request, raw_body, now, *, audit=None):
        """Check the authority and commit a request already verified by the HTTP binding."""
        reset_audit(audit, authenticated=True)
        try:
            units = _charge_units(raw_body)
            require(all(_atom(request.get(field)) for field in ("ctx", "record", "op", "kid")), "bad binding data")
            created, expires = request.get("created"), request.get("expires")
            require(type(created) is int and type(expires) is int and 0 <= created <= now < expires
                    and expires - created <= 30 and request.get("target") == ORIGIN + CHARGE_PATH, "bad target or time")
        except Invalid:
            audit_outcome(audit, "DENIED", "invalid-request")
            return 400, canonical({"error": "invalid"})
        audit_outcome(audit, "DENIED", "invalid-authority")
        try:
            with self._transaction() as db:
                decision_time = self._decision_time(now)
                if decision_time >= expires:
                    audit_outcome(audit, "DENIED", "expired-proof")
                    raise Invalid("expired while waiting for the authority store")
                code, charged = self._execute(db, request, units, decision_time, audit)
        except Invalid:
            code, charged = "DENIED", None
        if code == "COMMITTED" and audit is not None:
            audit.update(decision=code, reason="committed")
        if code == "RECONCILED":
            audit_outcome(audit, code, "outcome-recovered")
        if charged is not None:
            return 200, canonical({"charged": charged})
        return _ERROR_STATUS[code], canonical({"error": code.lower()})

    def _lookup(self, db, request, now, audit):
        body = request.body
        terms, _ = self._authorized_actor(db, body["chain"], body["appraisal"], body["key"], now)
        require(all(body[field] == terms[field] for field in _ACTOR), "lookup actor mismatch")
        intent = body["intent"]
        units = intent["units"]
        allowed_intent = _intent(terms, units)
        self._audit_caller(audit, terms, None, allowed_intent)
        if intent != allowed_intent:
            audit_outcome(audit, "DENIED", "intent-mismatch")
            raise Invalid("lookup intent mismatch")
        policy = db.execute("SELECT * FROM policy WHERE id = 1").fetchone()
        code = self._policy_code(policy, audit)
        if code:
            return code, None
        if not self._record(db, terms, body["record"]):
            return audit_outcome(audit, "REPLAY", "replay"), None
        if "lookup" not in terms["actions"] or not 0 < units <= terms["per"]:
            return audit_outcome(audit, "DENIED", "lookup-denied"), None
        code, prior = self._prior(db, terms, body["op"], digest(canonical(intent)), audit)
        if code is None:
            code = audit_outcome(audit, "DENIED", "lookup-denied")
        return code, prior["receipt"] if prior is not None else None

    def status(self, raw, now, *, audit=None):
        """Return a W1 response signed against the authenticated inquiry."""
        reset_audit(audit)
        request = self.binding.receive(raw, now)
        require(request.target == ORIGIN + STATUS_PATH, "wrong lookup route")
        if audit is not None:
            audit.update(authenticated=True, reason="invalid-authority")
        try:
            with self._transaction() as db:
                decision_time = self._decision_time(now)
                if decision_time != now:
                    now = decision_time
                    request = self.binding.receive(raw, now)
                code, receipt = self._lookup(db, request, now, audit)
        except Invalid:
            code, receipt = "DENIED", None
        if code == "RECONCILED":
            audit_outcome(audit, code, "outcome-recovered")
        status = 200 if code == "RECONCILED" else _ERROR_STATUS[code]
        payload = {
            "p": PROFILE, "code": code, "op": request.body["op"], "recipient": request.body["key"],
            "requestRef": digest(request.signature.encode("ascii")), "evidence": receipt,
        }
        wire, _ = self.binding.build(payload, now, self.fixture["signers"]["outcome"], status=status, request=request)
        return wire

    def status_request(self, op, units, now, *, record, ctx=CONTEXT_A):
        """Build a test-key W1 inquiry for an operation in the pilot account."""
        evidence = self.contexts[ctx]
        terms = self.binding.open_token(evidence["chain"][-1], "grant")["terms"]
        payload = {
            "p": PROFILE, "mode": "lookup", "record": record, "op": op,
            **{field: terms[field] for field in _ACTOR}, "intent": _intent(terms, units),
            "chain": evidence["chain"], "appraisal": evidence["appraisal"],
        }
        self.binding.shape("request", payload)
        wire, _ = self.binding.build(payload, now, evidence["kid"], path=STATUS_PATH)
        return wire

    def set_policy(self, *, revoked=None, allow_charge=None, held=None):
        """Set local policy flags for the synthetic pilot harness."""
        with self._transaction() as db:
            for field, value in (("revoked", revoked), ("allow_charge", allow_charge), ("held", held)):
                if value is not None:
                    require(type(value) is bool, "bad policy flag")
                    db.execute(f"UPDATE policy SET {field} = ? WHERE id = 1", (value,))

    def snapshot(self):
        """Observe effects and replay state in one consistent transaction."""
        with self._transaction() as db:
            charges = [tuple(row) for row in db.execute("SELECT op, units FROM charges ORDER BY op")]
            records = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            return {"charges": charges, "used": sum(units for _, units in charges), "records": records}
