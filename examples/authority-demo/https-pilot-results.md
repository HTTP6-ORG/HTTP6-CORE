# HTTP6 HTTPS header pilot results

The W1 header pilot completed twelve loopback runs on one machine on December 3, 2026. Each used TLS 1.3, public synthetic signing keys, and a fresh SQLite ledger. The client and verifier roles were reversed for each HTTP version and routing path.

| Negotiated version | Node.js signs, Python verifies | Python signs, Node.js verifies |
| --- | --- | --- |
| HTTP/1.1 | Direct passed. TLS-terminating proxy passed. | Direct passed. TLS-terminating proxy passed. |
| HTTP/2 | Direct passed. TLS-terminating proxy passed. | Direct passed. TLS-terminating proxy passed. |
| HTTP/3 | Direct passed. TLS-terminating proxy passed. | Direct passed. TLS-terminating proxy passed. |

Each run left one durable charge after exercising request verification, exact replay, changed intent, and receipt recovery. The offline harness also passed reciprocal wire verification, a durable restart, a shared-budget race, and revocation. These results describe one operator’s test setup. The [independent-operator trial](https://www.http6.org/roadmap/#operators) remains a separate milestone.

The [source ZIP](https://www.http6.org/examples/authority-demo/http6-authority-demo.zip) includes `w1-header-pilot/test_pilot.py` and both message implementations. Reproduce the matrix with Python and `jsonschema`, a loadable libsodium library, Node.js 22 or later, Go 1.25 or later, OpenSSL, and a curl build listing both `HTTP2` and `HTTP3` in `curl -V`. From `w1-header-pilot`, run the following commands.

```sh
transport_dir=$(mktemp -d)
(cd transport && go build -mod=readonly -o "$transport_dir/transport" .)
python3 -B test_pilot.py --transport "$transport_dir/transport" --curl /path/to/http3-capable-curl
```

The separate [interactive demo recording](https://www.http6.org/developers/authority-demo/) uses HTTP/1.1 for its seven-request authority and policy walkthrough.
