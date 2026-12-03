"""Verify a completed HTTP6 authority demo capture with configured fixture keys."""

import argparse
import copy
from http import HTTPStatus
import json
from pathlib import Path
import sys

PILOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PILOT))

from header_wire import (
    Binding, Invalid, TAG, W1_ARTIFACTS, one, require, unpack, verify_request, verify_response,
)
from provider import CHARGE_PATH, ORIGIN, STATUS_PATH
from wire import canonical, digest, no_duplicates
from worker import RESOURCE_KEY, STATUS_FIELDS, status_request


VECTORS = W1_ARTIFACTS / "schemas" / "w1-vectors"
SCOPE = ("root", "service", "account", "project", "purpose", "budget", "policy", "epoch")
INTENT_SCOPE = ("root", "service", "account", "project", "purpose")
CASES = (
    ("missing-proof", None, None, 403, "DENIED", "missing-proof"),
    ("over-limit", "ctx-a", 7, 403, "DENIED", "per-operation-limit"),
    ("commit", "ctx-a", 6, 200, "COMMITTED", "committed"),
    ("shared-budget", "ctx-b", 6, 409, "BUDGET", "shared-budget"),
    ("replay", "ctx-a", 6, 409, "REPLAY", "replay"),
    ("status", "ctx-a", 6, 200, "RECONCILED", "outcome-recovered"),
    ("revoked", "ctx-a", 4, 403, "DENIED", "revoked"),
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


def configured_binding():
    fixture = read_json(VECTORS / "fixtures.json")
    fixture["keys"] = {
        kid: {field: key[field] for field in ("kid", "kty", "crv", "x")}
        for kid, key in fixture["keys"].items()
    }
    return Binding(fixture, read_json(VECTORS / "schema.json"))


def fields_match(actual, expected, fields):
    return all(actual[field] == expected[field] for field in fields)


def inspect_approval(binding, evidence, now):
    approval = binding.open_token(evidence["approval"], "approval")
    root = binding.open_token(evidence["root"], "root")
    terms = root["terms"]
    require(root["approvalHash"] == digest(evidence["approval"].encode("ascii")) and
            fields_match(root, approval, ("subject", "challenge", "terms")), "approval does not bind to root")
    require(root["subject"] == "operator" and root["challenge"] == binding.f["challenge"], "wrong fixture approval")
    require(terms["id"] == terms["root"] and terms["parent"] == "" and terms["service"] == ORIGIN and
            terms["limit"] == 10 and terms["nbf"] <= now < terms["exp"], "unexpected approved scope")

    contexts = evidence["contexts"]
    require(set(contexts) == {"ctx-a", "ctx-b"}, "the demo needs two registered contexts")
    registered = {(holder, generation, key) for holder, generation, key in binding.f["generations"]}
    require((terms["holder"], terms["gen"], terms["key"]) in registered, "root actor is not registered")
    grants = {}
    for ctx, kid in (("ctx-a", "a1"), ("ctx-b", "b1")):
        evidence_context = contexts[ctx]
        root_token, child_token = evidence_context["chain"]
        child = binding.open_token(child_token, "grant")["terms"]
        appraisal = binding.open_token(evidence_context["appraisal"], "appraisal")
        require(root_token == evidence["root"] and child["parent"] == terms["id"] and child["id"] != terms["id"] and
                fields_match(child, terms, SCOPE), "delegation has unrelated parent or scope")
        require(child["key"] == evidence_context["kid"] == kid and child["key"] != terms["key"] and
                child["holder"] != terms["holder"] and
                (child["holder"], child["gen"], kid) in registered, "delegated actor is not registered")
        require(child["per"] == 6 <= child["limit"] == terms["limit"] and child["per"] <= terms["per"] and
                child["depth"] < terms["depth"] and set(child["actions"]) == {"charge", "lookup"} and
                set(child["actions"]) <= set(terms["actions"]) and
                terms["nbf"] <= child["nbf"] <= now < child["exp"] <= terms["exp"] and
                (not child["survive"] or terms["survive"]), "delegation does not narrow the approval")
        require(fields_match(appraisal, child, ("key", "holder", "gen", "service")) and
                appraisal["policy"] == "runtime-1" and appraisal["nbf"] <= now < appraisal["exp"],
                "runtime appraisal does not establish the delegated actor")
        grants[ctx] = child
    require(all(grants["ctx-a"][field] != grants["ctx-b"][field] for field in ("holder", "id")),
            "workers need distinct holders and grants")
    return approval, grants


def verify_displayed_approval(binding, displayed, approval, grants):
    terms = approval["terms"]
    expected = {field: terms[field] for field in ("project", "service", "purpose", "account", "budget", "limit", "root")}
    expected.update(subject=approval["subject"], issuer=binding.f["signers"]["root"], workers=[])
    for child in grants.values():
        expected["workers"].append({"holder": child["holder"], "key": child["key"], "generation": child["gen"],
                                    "grant": child["id"], "per": child["per"], "actions": child["actions"]})
    require(displayed == expected, "displayed approval or worker scope differs from signed evidence")


def verify_observation(snapshot, expected_charge, revoked):
    charges = snapshot["charges"]
    require(isinstance(charges, list) and len(charges) == snapshot["count"], "bad observer charge count")
    require(snapshot["revoked"] is revoked, "unexpected observed revocation state")
    if expected_charge is None:
        require(not charges and snapshot["charged"] == 0 and snapshot["balance"] == 10,
                "the observer recorded an unexpected effect")
        return
    require(len(charges) == 1 and fields_match(charges[0], expected_charge,
            ("operation", "units", "holder", "receipt")) and snapshot["charged"] == 6 and
            snapshot["balance"] == 4, "the observer did not preserve the one authorized charge")


def verify_actor(audit, binding, child, ctx, intent, *, status=False):
    caller = audit["caller"]
    require(audit["authenticated"] is True and audit["authorityVerified"] is True, "verified caller audit missing")
    expected = {"holder": child["holder"], "key": child["key"], "generation": child["gen"],
                "grant": child["id"], "root": child["root"], "issuer": binding.f["signers"]["root"]}
    require(fields_match(caller, expected, expected), "receiver attributed the request to the wrong caller")
    require(caller.get("context") == ctx or (status and caller.get("context") is None), "caller context mismatch")
    require(audit["intent"] == intent, "receiver attributed the wrong intent to the verified caller")


def decode_body(message):
    return json.loads(unpack(message["body"]), object_pairs_hook=no_duplicates)


def verify_status(binding, event, context, child, op, intent, now, receipt):
    q, r = event["request"], event["response"]
    require(q["target"] == ORIGIN + STATUS_PATH, "unexpected status request destination")
    raw = status_request(q["method"], q["headers"], unpack(q["body"]))
    inquiry = binding.receive(raw, now)
    require(inquiry.body["op"] == op and inquiry.body["intent"] == intent and
            inquiry.body["chain"] == context["chain"] and inquiry.body["appraisal"] == context["appraisal"] and
            fields_match(inquiry.body, child, ("holder", "key", "gen")), "status inquiry does not match the operation and actor")
    data = unpack(r["body"])
    headers = r["headers"]
    response_lines = [f'HTTP/1.1 {r["status"]} {HTTPStatus(r["status"]).phrase}',
                      f'cache-control: {one(headers, "cache-control")}']
    response_lines.extend(f"{field}: {one(headers, field)}" for field in STATUS_FIELDS)
    response_lines.append(f"content-length: {len(data)}")
    response = binding.receive(("\r\n".join(response_lines) + "\r\n\r\n").encode("ascii") + data, now, inquiry)
    require(response.body["code"] == "RECONCILED" and response.body["evidence"] == receipt,
            "status did not recover the original signed receipt bytes")
    recovery = {"originalReceipt": receipt, "requestRef": response.body["requestRef"],
                "record": inquiry.body["record"], "operation": inquiry.body["op"]}
    require(fields_match(event["evidence"], recovery, recovery),
            "displayed recovery evidence differs from signed response")
    return inquiry.body["record"]


def verify_bundle(bundle):
    """Verify signed artifacts and check separate recorded SQLite observations."""
    require(bundle["profile"] == TAG and bundle["complete"] is True, "expected a complete HTTP6 header demo capture")
    now = bundle["clock"]
    require(type(now) is int and now > 0, "invalid recorded fixture clock")
    events = bundle["events"]
    require([event["step"] for event in events] == [case[0] for case in CASES], "events missing or out of order")
    binding = configured_binding()
    signed = bundle["signedApproval"]
    approval, grants = inspect_approval(binding, signed, now)
    verify_displayed_approval(binding, bundle["approval"], approval, grants)

    committed = None
    committed_request = None
    record_ids = set()
    operation_ids = set()
    for event, (step, ctx, units, status, decision, reason) in zip(events, CASES, strict=True):
        audit, q, r = event["audit"], event["request"], event["response"]
        before, after = event["effect"]["before"], event["effect"]["after"]
        require(all(name == name.lower() for message in (q, r) for name in message["headers"]),
                f"expected normalized captured header names for {step}")
        require(event["transport"] == {"tls": "TLSv1.3", "http": "1.1"}, f"unexpected recorded transport for {step}")
        require(r["status"] == status and audit["decision"] == decision and audit["reason"] == reason,
                f"unexpected decision for {step}")
        require(event["verification"] == {"response": ctx is not None, "receipt": step in {"commit", "status"}},
                f"displayed verification disagrees with signed evidence for {step}")
        verify_observation(before, committed, step == "revoked")
        if ctx is None:
            require(q["method"] == "POST" and q["target"] == ORIGIN + CHARGE_PATH and
                    "http6-authority" not in q["headers"] and "signature" not in r["headers"] and
                    audit["authenticated"] is False and audit["authorityVerified"] is False and audit["caller"] is None,
                    "missing-proof event falsely claims verified identity or a signed response")
            require(decode_body(q) == {"units": 6} and decode_body(r) == {"error": "request rejected"},
                    "unexpected unsigned request or public rejection")
        else:
            child = grants[ctx]
            intent = {**{field: child[field] for field in INTENT_SCOPE}, "action": "charge", "units": units}
            verify_actor(audit, binding, child, ctx, intent, status=step == "status")
            if step == "status":
                record = verify_status(binding, event, signed["contexts"][ctx], child, committed["operation"], intent,
                                       now, committed["receipt"])
            else:
                require(q["target"] == ORIGIN + CHARGE_PATH, "unexpected charge request destination")
                request = verify_request(binding, q["method"], q["target"], q["headers"], unpack(q["body"]), now)
                require(request["ctx"] == ctx and request["kid"] == child["key"] and decode_body(q) == {"units": units},
                        f"wrong signed actor or amount for {step}")
                verify_response(binding, status, r["headers"], unpack(r["body"]), request, RESOURCE_KEY, now)
                expected_body = {"charged": units} if step == "commit" else {"error": decision.lower()}
                require(decode_body(r) == expected_body, f"wrong signed response body for {step}")
                record = request["record"]
                require(event["evidence"]["record"] == record and event["evidence"]["operation"] == request["op"],
                        "displayed operation or replay record differs from signed request")
                if step == "replay":
                    require(q == committed_request and record in record_ids, "expected original byte-for-byte signed request")
                else:
                    require(request["op"] not in operation_ids, "new requests reused a business operation")
                    operation_ids.add(request["op"])
                if step == "over-limit":
                    require(units > child["per"] and units <= before["balance"], "case does not isolate the per-operation limit")
                    require(audit["details"] == {"limit": child["per"], "requested": units}, "unexpected audit limit")
                if step == "shared-budget":
                    require(units <= child["per"] and units > before["balance"], "case does not isolate the shared budget")
                    require(audit["details"] == {"limit": child["limit"], "requested": units, "available": before["balance"]},
                            "unexpected audit budget")
                if step == "revoked":
                    require(units <= child["per"] and units <= before["balance"], "case does not isolate revocation")
                if step == "commit":
                    committed_request = q
                    receipt = after["charges"][0]["receipt"]
                    outcome = binding.open_token(receipt, "outcome")
                    require(outcome["op"] == request["op"] and outcome["intentHash"] == digest(canonical(intent)) and
                            fields_match(outcome, child, ("holder", "service", "project", "account", "root", "epoch")) and
                            outcome["units"] == units and outcome["at"] == now, "persisted receipt does not match signed intent")
                    require(event["evidence"]["originalReceipt"] == receipt, "displayed receipt differs from signed evidence")
                    require(audit["details"] == {"limit": child["limit"], "requested": units, "available": after["balance"]},
                            "unexpected audit commit totals")
                    committed = {"operation": request["op"], "units": units, "holder": child["holder"], "receipt": receipt}
            if step != "replay":
                require(record not in record_ids, "fresh transmission reused a record")
                record_ids.add(record)
        verify_observation(after, committed, step == "revoked")

    verify_observation(bundle["ledger"], committed, True)
    return {"events": len(events), "signedRequests": len(events) - 1, "signedResponses": len(events) - 1,
            "charges": 1, "charged": 6, "remaining": 4, "receiptSha256": digest(committed["receipt"].encode("ascii"))}


def tamper_checks(bundle):
    """Exercise rejection of a changed operation, response, receipt, approval, and observed effect."""
    def replace_charge_body(example):
        example["events"][1]["request"]["body"] = "eyJ1bml0cyI6OH0="

    def swap_signed_response(example):
        example["events"][4]["response"]["headers"]["signature"] = example["events"][2]["response"]["headers"]["signature"]

    def swap_approval(example):
        example["signedApproval"]["approval"] = example["signedApproval"]["root"]

    def swap_receipt(example):
        example["events"][2]["effect"]["after"]["charges"][0]["receipt"] = example["signedApproval"]["root"]

    def change_observed_effect(example):
        example["events"][1]["effect"]["after"]["balance"] = 9

    def spoof_attribution(example):
        example["events"][2]["audit"]["caller"]["holder"] = "agent-b"

    controls = (replace_charge_body, swap_signed_response, swap_approval, swap_receipt, change_observed_effect,
                spoof_attribution)
    for change in controls:
        altered = copy.deepcopy(bundle)
        change(altered)
        try:
            verify_bundle(altered)
        except Invalid:
            continue
        raise Invalid(f"altered evidence was accepted: {change.__name__}")
    return len(controls)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--tamper-checks", action="store_true")
    args = parser.parse_args()
    try:
        require(args.capture.stat().st_size <= 2_000_000, "capture exceeds demo size limit")
        bundle = read_json(args.capture)
        result = verify_bundle(bundle)
        if args.tamper_checks:
            result["tamperRejections"] = tamper_checks(bundle)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
        raise SystemExit(f"FAIL {error}") from None
    print("PASS " + json.dumps(result, sort_keys=True))
    print("Signatures verified with local synthetic trust keys at the fixture clock.")
    print("Recorded SQLite observations were checked for consistency with the signed receipt and expected ledger effects.")


if __name__ == "__main__":
    main()
