"""HTTP6 W1 header binding over normalized HTTP messages."""

import hashlib
from pathlib import Path
import re
import sys

W1_ARTIFACTS = Path(__file__).resolve().parents[1] / "http6-clean-website/public/artifacts"
sys.path.insert(0, str(W1_ARTIFACTS / "reports"))

from wire import Binding, Invalid, TIME_MAX, b64, require, unpack

TAG = "http6-w1-header-00"
MEDIA = "application/json"
NO_STORE = "private, no-store"
MAX_BODY = 65_536
ATOM = r"[a-z0-9][a-z0-9-]{0,63}"
TARGET = re.compile(r"https://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~/-]*)")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
AUTHORITY = re.compile(
    rf'ctx="({ATOM})"[ \t]*,[ \t]*record="({ATOM})"[ \t]*,[ \t]*op="({ATOM})"'
)
PARAMETERS = re.compile(
    rf';created=(0|[1-9][0-9]{{0,11}});expires=(0|[1-9][0-9]{{0,11}});'
    rf'keyid="({ATOM})";alg="ed25519";tag="{TAG}"'
)
SIGNATURE = re.compile(r"w1=:([A-Za-z0-9+/]{86}==):")
REQUEST_PARTS = ('"@method"', '"@target-uri"', '"content-type"', '"content-digest"', '"http6-authority";sf')
RESPONSE_PARTS = (
    '"@status"', '"content-type"', '"content-digest"', '"@method";req', '"@target-uri";req',
    '"content-digest";req', '"http6-authority";req;sf', '"signature-input";req;sf',
)
UNSUPPORTED_FIELDS = {"content-encoding", "transfer-encoding", "trailer", "early-data"}


def one(headers, name):
    values = headers.get(name)
    require(isinstance(values, list) and len(values) == 1 and isinstance(values[0], str), f"invalid {name}")
    return values[0]


def check_target(target):
    match = TARGET.fullmatch(target) if isinstance(target, str) and len(target) <= 2048 else None
    require(match, "invalid target")
    host, port, path = match.groups()
    labels = host.split(".")
    require(len(host) <= 253 and all(DNS_LABEL.fullmatch(label) for label in labels) and
            labels[-1][0].isalpha() and (port is None or 0 < int(port) <= 65535 and port != "443") and
            not {".", ".."}.intersection(path.split("/")), "noncanonical target")


def authority_field(ctx, record, op):
    require(all(isinstance(value, str) and re.fullmatch(ATOM, value) for value in (ctx, record, op)),
            "invalid authority identifiers")
    return f'ctx="{ctx}", record="{record}", op="{op}"'


def content_digest(body):
    require(isinstance(body, bytes) and 0 < len(body) <= MAX_BODY, "invalid body length")
    return "sha-256=:" + b64(hashlib.sha256(body).digest()) + ":"


def check_content(headers, body):
    require(isinstance(headers, dict) and all(isinstance(name, str) and name == name.lower() for name in headers),
            "invalid header names")
    require(not UNSUPPORTED_FIELDS.intersection(headers), "unsupported message framing")
    if "content-length" in headers:
        require(one(headers, "content-length") == str(len(body)), "content-length mismatch")
    digest = content_digest(body)
    require(one(headers, "content-type") == MEDIA and one(headers, "content-digest") == digest,
            "content type or digest mismatch")
    return digest


def params(parts, created, expires, kid):
    require(isinstance(kid, str) and re.fullmatch(ATOM, kid), "invalid key identifier")
    return f'({" ".join(parts)});created={created};expires={expires};keyid="{kid}";alg="ed25519";tag="{TAG}"'


def sign_fields(binding, parts, values, body, kid, now):
    require(type(now) is int and 0 <= now <= TIME_MAX - 30, "invalid signing time")
    parameters = params(parts, now, now + 30, kid)
    signature = binding.sign(kid, Binding.signature_base(parts, values, parameters))
    return {
        "content-type": [MEDIA],
        "content-digest": [content_digest(body)],
        "signature-input": ["w1=" + parameters],
        "signature": ["w1=:" + b64(signature) + ":"],
    }


def check_signature(binding, parts, values, headers, now, expected_kid=None):
    signature_input = one(headers, "signature-input")
    match = PARAMETERS.search(signature_input)
    require(match and match.end() == len(signature_input), "invalid signature parameters")
    created, expires, kid = int(match[1]), int(match[2]), match[3]
    parameters = params(parts, created, expires, kid)
    require(signature_input == "w1=" + parameters and type(now) is int and
            0 <= created <= now < expires <= TIME_MAX and expires - created <= 30 and
            (expected_kid is None or kid == expected_kid), "signature scope or time mismatch")
    signature = SIGNATURE.fullmatch(one(headers, "signature"))
    require(signature, "malformed signature")
    base = Binding.signature_base(parts, values, parameters)
    binding.crypto.verify(binding.key(kid), base, unpack(signature[1]))
    return {"kid": kid, "created": created, "expires": expires, "signatureInput": signature_input}


def request_metadata(target, ctx, record, op, digest, authority):
    return {"method": "POST", "target": target, "ctx": ctx, "record": record, "op": op,
            "digest": digest, "authority": authority}


def sign_request(binding, target, body, ctx, record, op, kid, now):
    check_target(target)
    authority, digest = authority_field(ctx, record, op), content_digest(body)
    values = ("POST", target, MEDIA, digest, authority)
    headers = sign_fields(binding, REQUEST_PARTS, values, body, kid, now)
    headers["http6-authority"] = [authority]
    return dict(request_metadata(target, ctx, record, op, digest, authority), headers=headers, body=body,
                kid=kid, created=now, expires=now + 30, signatureInput=one(headers, "signature-input"))


def verify_request(binding, method, target, headers, body, now):
    require(method == "POST", "invalid method")
    check_target(target)
    digest = check_content(headers, body)
    match = AUTHORITY.fullmatch(one(headers, "http6-authority"))
    require(match, "malformed authority")
    ctx, record, op = match.groups()
    authority = authority_field(ctx, record, op)
    values = (method, target, MEDIA, digest, authority)
    signed = check_signature(binding, REQUEST_PARTS, values, headers, now)
    return dict(request_metadata(target, ctx, record, op, digest, authority), **signed)


def response_values(status, digest, request):
    require(type(status) is int and 200 <= status <= 599 and not 300 <= status <= 399, "invalid response status")
    return (status, MEDIA, digest, request["method"], request["target"], request["digest"],
            request["authority"], request["signatureInput"])


def sign_response(binding, status, body, request, kid, now):
    values = response_values(status, content_digest(body), request)
    headers = sign_fields(binding, RESPONSE_PARTS, values, body, kid, now)
    headers["cache-control"] = [NO_STORE]
    return {"status": status, "headers": headers, "body": body}


def verify_response(binding, status, headers, body, request, kid, now):
    digest = check_content(headers, body)
    require(one(headers, "cache-control") == NO_STORE, "missing no-store response policy")
    values = response_values(status, digest, request)
    return check_signature(binding, RESPONSE_PARTS, values, headers, now, expected_kid=kid)
