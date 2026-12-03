# HTTP6 authority demo

A synthetic approval gives two workers separate signing keys and six-credit per-request limits against a shared ten-credit project budget. The browser shows the approval, the request, and the receiving service’s decision. The scripted workers send actual HTTPS requests to a resource on the same machine. The resource evaluates its local policy and commits any permitted charge in SQLite.

## Run the live browser demo

Use Python 3.10 or later, libsodium installed as a system library, OpenSSL, and Go. The pinned transport module requires Go 1.25 or later and may select a newer toolchain. From `w1-header-pilot`, install the Python dependency and start the demo.

```sh
python3 -m pip install 'jsonschema>=4,<5'
python3 -B authority_demo/serve.py
```

Open `http://127.0.0.1:4330/`. Select **Load demo approval**, then advance through the seven requests. Each new run starts with a fresh ledger. The browser controls bind to loopback, and the worker-to-resource requests use HTTP/1.1 with TLS 1.3. The runner creates and trusts a temporary certificate for the reserved `compute.example` demo origin. No real approval, money, or credentials are used. Use `--transport /path/to/transport` if you have already built the pilot transport.

Start with Worker A’s signed request for seven credits. The receiver checks the signing key, runtime generation, and authority chain, then applies the six-credit limit. The denial leaves all ten credits available. A later six-credit request is committed once. A second worker with its own valid grant is subject to the same shared budget. The exact replay is denied. An authorized status request returns the original receipt byte for byte. A final four-credit request has a verified signature and is denied after revocation. The resource ends with one six-credit charge and four available credits.

## Inspect and verify the evidence

In **Agent requests**, select a case to see its captured headers. After the six-credit charge, compare it with the unsigned case. Both use the same method, destination, content type, and body bytes. The browser can check a copy with a changed amount or destination locally. Select the live replay case to inspect the receiver’s one-use decision. Open **Inspect HTTP request and response** if you want the full signed exchange. In the receiving-service panel, open the receiver checks to inspect the decision reason. Reasons come from the operator trace. The signed HTTP6 responses keep the profile’s existing decision codes. A separate read-only SQLite observer supplies the committed charges and balances. The exact signed approval appears under the human approval and is linked by digest from the signed issuer root.

After the final step, select **Download evidence** and verify the resulting JSON file. The source ZIP also includes a recorded `../evidence.json` to verify with the same command.

```sh
python3 -B authority_demo/verify.py /path/to/http6-authority-evidence.json --tamper-checks
```

To make and verify a new recording without opening a browser, choose an unused output filename.

```sh
python3 -B authority_demo/serve.py --record /tmp/http6-authority-evidence.json
python3 -B authority_demo/verify.py /tmp/http6-authority-evidence.json --tamper-checks
```

The verifier uses independently configured public fixture keys to check the approval, grants, application signatures, and receipt association. It checks the recorded SQLite observations against the signed receipt and expected effects. The SQLite snapshots and TLS metadata are local observations in the capture. This recording documents synthetic one-host evidence. The pilot’s separate interoperability matrix documents its other HTTP versions.

## Run the hosted container

Build from the extracted source archive or the GitHub `examples/authority-demo` directory. The container needs no account credentials or private signing keys. For a local container test, publish the browser port on loopback only.

```sh
docker build -t http6-authority-demo .
docker run --rm -p 127.0.0.1:4330:8080 \
  -e HTTP6_DEMO_ORIGIN=http://127.0.0.1:4330 http6-authority-demo
```

For public hosting, use `HTTP6_DEMO_ORIGIN` with the canonical public HTTPS origin and route that origin’s traffic to the container’s `PORT`. Keep one running replica for this demonstration. The application gives each browser a private, short-lived synthetic session. Expired or restarted sessions require a fresh run. Download the signed evidence before closing the browser. The private resource listeners and SQLite data stay inside the container.
