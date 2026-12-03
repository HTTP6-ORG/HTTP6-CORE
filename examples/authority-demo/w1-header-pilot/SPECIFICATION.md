# HTTP6 Authority over HTTPS

**Project specification, draft 00 · 2 December 2026**  
**HTTPS binding identifier `http6-w1-header-00`**

## 1. Scope

HTTP6 Authority is an application-layer authorization protocol for authenticated requests made under delegated authority. It lets a resource verify the acting key, the authority inherited from a human approval, and the action the caller requests under that authority. It lets the caller verify the response and evidence of the committed effect. This specification defines the authority model, an HTTPS message binding, and a reference charge application that can be implemented from the wire contract and test vectors.

HTTP6 is the protocol designation. HTTPS carries the exchange and authenticates the receiving service. The ordinary HTTP version governs framing and delivery. A client can use HTTP6 Authority over HTTPS with HTTP/1.1, HTTP/2, or HTTP/3. The signature covers HTTP message semantics shared by those versions. Its validity is independent of the HTTP version, connection, stream, and TLS session. The HTTPS binding requires TLS 1.3 and uses the `https` URI scheme, standard certificate validation, and ordinary HTTP version negotiation. [HTTP semantics, RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) · [HTTP/1.1, RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html) · [HTTP/2, RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) · [HTTP/3, RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html) · [TLS 1.3, RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html)

An API operator enables the binding on specific routes. The existing API continues to define the request and response bodies. The binding adds authorization evidence through HTTP fields, and the application mapping defines which effect the authorized request can cause. The mapping in section 8 demonstrates one JSON charge operation. The W1 evidence format and receipt interface in sections 6 and 9 provide compatibility with the existing W1 binding. Each binding has its own signed profile tag. [W1 Internet-Draft](https://datatracker.ietf.org/doc/html/draft-rosario-http6-w1-profile-00)

The terms **MUST**, **MUST NOT**, **SHOULD**, and **MAY** have their BCP 14 meanings when capitalized. [BCP 14, RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) · [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)

## 2. Authority and trust model

| Role | Responsibility |
| --- | --- |
| Approving principal | Authorizes an initial action set, purpose, resource scope, validity interval, and applicable delegation and spending limits. |
| Admission authority | Verifies principal approval and possession of the enrolled instance key, then issues the root receipt. |
| Delegation authority | Registers derived grants within the limits of an active parent grant. |
| Runtime appraiser | Attests that a particular key and generation belong to a currently eligible acting instance for the named service. |
| Request signer | Uses that instance key to sign a particular HTTPS request and reference the applicable authorization context. |
| Resource and state authority | Evaluate current grants, runtime state, resource policy, replay state, and limits. The resource commits the effect and authenticates the outcome. |

A deployment MUST configure the permitted service origin, protected routes, application mapping, accepted profile tag, trusted issuers and keys by role, runtime appraisal policy, active key bindings, and authoritative operation store. The client obtains the expected profile and response-key configuration through a trusted channel. A `keyid` or context identifier received from a client selects an entry within that configuration. It MUST NOT establish a trust anchor, retrieve a caller-supplied URL, or confer authority on its own. Keep the service response key's role distinct from that of an acting instance even when the same operator administers both.

A **holder** identifies a logical workload. An active **generation** and its key identify one enrolled instance of that workload. A **root** identifies the initial approval lineage. The **authorization context** is an immutable, origin-scoped association of a context identifier, the authorized leaf key, an ordered root-to-leaf grant chain, and a runtime appraisal. Store the evidence directly or resolve immutable references under the resource's configured trust. Provisioning and key distribution use an authenticated administrative channel. The HTTPS binding supplies no provisioning endpoint.

The resource MUST verify the evidence and the current status of each ancestor before admission. A child MUST retain the parent's root, service, account, project, purpose, budget, policy, and epoch. Its permitted actions and validity interval MUST be within the parent's. Its delegation depth MUST strictly decrease, and its per-operation and aggregate limits MUST be no greater. A child gets a distinct holder and key. The root points to itself and has an empty parent. Every other grant names its immediate parent. Check registered issuer authority, chain ordering, uniqueness, and immutability at verification. A signed survival permission can allow continued use after a parent process exits only within the parent's corresponding permission. Ancestor expiry and revocation continue to apply.

The resource MUST match the request signer to the leaf grant and current appraisal for the same holder, key, generation, and service. A key or generation change requires authorized enrollment and fresh evidence. Apply current revocation and local policy at the point of effect, including when cryptographically valid evidence was issued earlier. Hold new effects while required trust or state is unavailable.

## 3. HTTPS transport and message constraints

- Complete a TLS 1.3 handshake with standard HTTPS server authentication before sending or processing protected requests. Reject requests carried in early data and requests bearing `Early-Data`. A gateway MUST preserve this rule on all legs. A `425 Too Early` response indicates that the client may make a new authenticated transmission after the handshake. [Service identity, RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html) · [Early data in HTTP, RFC 8470](https://www.rfc-editor.org/rfc/rfc8470.html)
- This revision admits `POST`, a nonempty body of at most 65,536 octets, exactly `application/json` as the content type, and unambiguous fixed-length framing. Use `Content-Length` matching the delivered body. Reject transfer or content coding, trailers, and conflicting lengths. The ingress limit is 16,384 octets of request header metadata. Count the host, method and path lengths plus each decoded field name and value length and four octets per field occurrence. A deployment MAY impose tighter limits consistently at the client and resource.
- The target is an absolute HTTPS URI. It has a lower-case ASCII DNS host of at most 253 characters. Each DNS label is 1 to 63 characters, begins and ends with a lower-case letter or digit, and permits hyphens internally. The final label starts with a letter. The optional port is a decimal integer from 1 to 65535 with no leading zeros, and the default port 443 is represented by omission. The path begins with `/` and contains only ASCII letters, digits, `.`, `_`, `~`, `-`, and `/`. Reject a path beginning `//`, dot segments (`.` or `..`), user information, query, fragment, percent encoding, and targets exceeding 2,048 characters. The verifier compares the actual HTTPS origin and path to a configured protected route.
- For HTTP/1.1, derive the effective target from the authenticated HTTPS request, the validated `Host`, and the exact origin-form path. For HTTP/2 and HTTP/3, derive it from the validated `:scheme`, `:authority`, and `:path` values. Reject authority disagreement. A TLS-terminating proxy may translate between HTTP versions while preserving the external HTTPS target, method, covered fields, transmitted content, and response association through to the verifier. Establish external origin provenance from trusted ingress configuration and authenticated proxy transport. Reject a change to any covered input unless a separately authorized caller signs a new request for the transformed operation.
- A protected route MUST enforce the selected profile before work executes or protected data is returned. An omitted, stripped, malformed, or unknown profile MUST cause rejection. The route enforces the same authority policy on all supported HTTP versions. Any additional application authentication applies alongside that policy. An unsigned header or cookie MUST NOT override signed intent or the verified context's account, resource, or limits.

The header presentation below uses textual HTTP field names. HTTP/2 and HTTP/3 encode field names in lower case. Field-name case and transport framing contribute no bytes to the signature base. [RFC 9110 field semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-5) · [RFC 9421 derived components](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.2)

## 4. Authority field and request signatures

### 4.1 `HTTP6-Authority`

`HTTP6-Authority` is an end-to-end request field and an RFC 9651 Dictionary. This revision requires one field occurrence and exactly three members, in the order `ctx`, `record`, `op`. Their values are unescaped quoted strings, without member parameters. Each value matches `[a-z0-9][a-z0-9-]{0,63}`. Emit a comma followed by one space between members. Recipients accept space or horizontal tab around commas and use RFC 9421 `;sf` canonicalization to sign the serialized Dictionary. Validate member count, order, and uniqueness before a generic Dictionary parser can collapse duplicates. The field belongs in the header section. [Structured Fields, RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html) · [Strict Structured Fields serialization, RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.1.1)

```http
HTTP6-Authority: ctx="ctx-a", record="rec-918c", op="op-7841"
```

| Member | Semantics |
| --- | --- |
| `ctx` | Origin-scoped reference to an immutable authorization context matched to the signing key. |
| `record` | Identifier for one authenticated transmission, drawn from the same replay namespace as W1 status requests. |
| `op` | Stable application operation identifier scoped to the service and account. A retry or status inquiry uses the same operation identifier. |

### 4.2 Content digest and signature parameters

Send one `Content-Digest` Dictionary with a single `sha-256` byte sequence. Its value is the SHA-256 digest of the exact HTTP content octets using standard padded Base64 inside colon delimiters. Compute it before parsing, normalizing, or transforming JSON. Require the canonical `sha-256=:...:` form. [Digest Fields, RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html)

Send one `Signature-Input` and one `Signature` field, each with exactly one Dictionary member labeled `w1`. Use ordinary Ed25519 with the RFC 9421 algorithm identifier `ed25519`. The `Signature` member is a 64-octet byte sequence encoded in canonical padded Base64. Verify all 64 octets under the configured Ed25519 public key. [HTTP Message Signatures, RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) · [Ed25519, RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)

Cover these components in this order.

```text
"@method" "@target-uri" "content-type" "content-digest" "http6-authority";sf
```

Append `created`, `expires`, `keyid`, `alg="ed25519"`, and `tag="http6-w1-header-00"` to the component list in that order. The key identifier uses the same identifier grammar as `ctx`. Times are canonical nonnegative decimal integers in whole Unix seconds UTC, up to `253402300799` inclusive. Require `created <= now < expires` and `0 < expires - created <= 30`. Evaluate this interval without implicit clock skew tolerance. A receiver that cannot establish a trustworthy current time MUST hold the operation. The reference signers set `expires = created + 30`.

Construct the signature base according to RFC 9421. For each covered component, emit its exact quoted identifier and parameters, a colon and one space, then its derived value. Follow the covered components with `"@signature-params": ` and the inner list and parameters, with the `w1=` Dictionary label omitted on that final line. Join lines with a single LF and omit the final LF. The signature base is ASCII. Verify the expected component list and parameter values before using the signature result to authorize any effect. [RFC 9421 signature base](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.5)

## 5. Resource verification and operation state

The resource MUST complete checks 1 through 3 before consuming a record or causing an effect. It may parse the authenticated application body before resolving the context. Steps involving current state MUST share the serialization boundary with the protected state change or be rechecked at the point of effect against current authoritative state.

1. Enforce the ingress and route policy. Check framing, field occurrences, the expected signature profile, target, method, and freshness. Recompute the digest and verify the signature using the configured candidate key.
2. Resolve `ctx` under the protected origin. Verify evidence signatures and issuer roles, registered lineage, leaf and appraisal binding, generation, expiry, revocation, and local policy. Confirm that required policy and operation state are available. Recheck time after waiting for the authoritative store.
3. Validate the application request and normalize all effect-changing values once. The verifier and execution path MUST agree on the meaning used to admit, compare, and execute the operation. Parse ambiguity, unknown critical values, or a failed policy mapping cause rejection before the effect.
4. Consume the record at most once in the namespace `(service, signing key identifier, generation, record)`. A previously consumed record produces a replay decision. Use the same namespace across ingress paths and bindings that can act on the same state. Keep consumed record identifiers for the lifetime of the active generation or enforce equivalent uniqueness through rotation. Install replay state only after cryptographic proof and grant/appraisal validation.
5. Look up the operation by `(service, account, op)`. Bind a new operation to the original holder, root, and normalized intent. An authorized retry with matching intent retrieves the prior outcome. An entitled caller reusing that operation ID for different intent receives a conflict. Deny an unrelated holder or root without revealing whether an earlier outcome exists. If the protected state is unresolved, hold the effect or return the applicable uncertain outcome through the configured authority workflow.
6. For a new operation, enforce the action, resource policy, per-operation limit, and applicable shared allowance under an atomic decision. Commit a unique effect and retain its authenticated outcome with the operation. Preserve the operation record through crash and restart and for the supported retry and reconciliation lifetime. If an external sink participates, its authoritative observation and idempotency must resolve whether the prior effect occurred before permitting another execution. A timeout is insufficient evidence of either commitment or no effect.

An automatic retry uses a fresh `record`, the same `op`, the original normalized intent, and a newly signed request. Clients SHOULD allocate record IDs from a collision-resistant source, such as 16 random bytes encoded as lower-case hex. A client that has lost a reply may use the signed W1 status exchange in section 9. If authority, replay, or operation state might have rolled back, the resource MUST suspend effects until an authoritative reconciliation restores consistent state. A resource that issues an outcome is responsible for evidence of the committed effect.

## 6. W1 signed authority evidence

The interoperable evidence mapping in this revision uses W1 compact JWS objects. The header is canonical JSON with exactly `alg` equal to `Ed25519`, `kid` naming the configured issuer key, and `typ` equal to `http6-w1+jws`. The payload is canonical JSON with `p` equal to `http6-w1-00`, `kind`, and the members for its object kind. Encode header, payload, and signature using unpadded Base64url. Sign the ASCII encoded header, a period, and encoded payload. The verifier checks signature, exact field set, expected kind, and configured signer role. W1 evidence uses the fully specified Ed25519 JWS algorithm name. The HTTPS signature's lower-case `ed25519` algorithm identifier belongs to the separate HTTP Message Signatures registry. [JWS, RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html) · [Fully specified JOSE algorithms, RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)

Canonical W1 JSON is UTF-8 using the JSON Canonicalization Scheme restricted to printable ASCII names and strings, booleans, null, arrays, objects, and unsigned integers. Sort object member names in ASCII order, retain array order, omit unnecessary whitespace, and use canonical JSON string escaping. Reject duplicate or unknown members, noncanonical encodings, and out-of-range values. Use whole Unix seconds for `nbf`, `exp`, `iat`, and `at` with the bound in section 4.2. Other numeric values are at most `2147483647`. All identifiers use the binding's identifier grammar except declared empty `parent`, `service` HTTPS origins, and 64-character lower-case hexadecimal SHA-256 hashes. The W1 `service` field uses `https://` followed by a configured DNS host of at most 100 characters, with the default port implied. The W1 mapping therefore uses a portless logical origin even though the general HTTPS target syntax can represent nondefault ports. A permission list has one to eight distinct action identifiers sorted in ASCII order. A grant chain has one to nine compact objects and each object is limited to 8,192 ASCII characters. [JSON Canonicalization Scheme, RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) · [W1 evidence schemas](../http6-clean-website/public/artifacts/schemas/w1-vectors/schema.json)

| `kind` | Required members besides `p` and `kind` | Authorized signer |
| --- | --- | --- |
| `approval` | `challenge`, `subject`, `terms` | Enrolled approving principal |
| `join` | `termsHash`, `service`, `holder`, `key`, `gen`, `nbf`, `exp` | Enrolled or proposed instance key |
| `root` | `challenge`, `subject`, `terms`, `approvalHash` | Admission authority |
| `request_grant` | `termsHash`, `joinHash`, `service`, `parent`, `key`, `gen`, `nbf`, `exp` | Current immediate parent key |
| `grant` | `terms` | Delegation authority |
| `appraisal` | `holder`, `key`, `gen`, `service`, `policy`, `nbf`, `exp` | Runtime appraiser |
| `permit` | `id`, `root`, `service`, `account`, `project`, `budget`, `policy`, `op`, `holder`, `key`, `gen`, `units`, `intentHash`, `epoch`, `fence`, `iat`, `exp` | State authority |
| `outcome` | `row`, `permit`, `service`, `root`, `account`, `project`, `op`, `holder`, `intentHash`, `units`, `epoch`, `at` | Committing resource |

`terms` contains exactly `id`, `root`, `parent`, `holder`, `key`, `gen`, `service`, `account`, `project`, `purpose`, `actions`, `depth`, `limit`, `per`, `budget`, `policy`, `epoch`, `nbf`, `exp`, and `survive`. `actions` is the sorted permission list. `gen`, `depth`, `limit`, `per`, and `epoch` are unsigned integers. `depth` is at most eight. `survive` is Boolean. `per` bounds one operation and `limit` bounds aggregate exposure under the grant. The validity interval includes `nbf` and excludes `exp`. Terms MUST satisfy `per <= limit` and `nbf < exp`.

The admission authority binds approval to a fresh consumed challenge, the same displayed terms, and the key's possession evidence in `join`. A child issuance binds the parent's `request_grant`, the child's `join`, and the registered terms and current appraisal. A `termsHash` or `intentHash` is SHA-256 of the corresponding canonical JSON bytes. An `approvalHash` or `joinHash` is SHA-256 of the complete compact object ASCII bytes, including its signature. The resource validates the registered root receipt and every registered delegation, then validates the assigned appraisal. A provider may retain ceremony details privately when it has configured trust in the role attesting to them.

## 7. Signed service responses

A signed response uses `application/json`, `Content-Digest`, `Signature-Input`, and `Signature` as in section 4.2, with a configured responding resource key and its own freshness interval. It covers these components in order.

```text
"@status" "content-type" "content-digest" "@method";req "@target-uri";req "content-digest";req "http6-authority";req;sf "signature-input";req;sf
```

`@status` is the final three-digit HTTP status as a decimal string. The `;req` components come from the associated request. Use the verified request digest, canonical `HTTP6-Authority` Dictionary, and canonical request `Signature-Input` Dictionary including its `w1=` label when reconstructing the response signature base. Return `Cache-Control: private, no-store`. A client MUST verify the expected resource key, response digest, signed status, independent freshness, and association with the exact original request. A response to a different transmission cannot serve as the response to a retry. Redirect responses are outside this profile, and clients MUST NOT follow a redirect using the original authority proof.

A signature establishes that a configured signer made the covered statement. A resource that claims a committed effect MUST match that statement to its durable record and signed outcome. A generic unsigned error may reject input before authentication. A client receiving an unsigned error, transport failure, or unverifiable response MUST treat the operation's outcome as unknown and use authenticated reconciliation before permitting a new business operation.

## 8. Reference application mapping

The `credits-1` reference mapping protects `POST https://compute.example/charge`. The UTF-8 JSON request is an object with exactly one member, `units`, a positive integer. Reject duplicate properties, unknown properties, fractions, exponents, Boolean values, and malformed UTF-8. JSON whitespace may vary. The signature protects the actual bytes. Equivalent valid bytes can map to the same normalized operation intent.

The normalized intent contains exactly `root`, `service`, `account`, `project`, and `purpose` from the verified grant, `action` equal to `charge`, and the validated `units`. Its hash is the SHA-256 hash of its canonical W1 JSON. The application MUST check current permission for `charge` and sufficient allowance. The fixture account uses a six-credit per-operation maximum for its delegated actors and a ten-credit shared ceiling. Those values are configured application policy, with the actual signed leaf limit also enforced.

| Status | Authenticated application meaning |
| --- | --- |
| `200` | The effect committed or the authorized retry reconciled it. The JSON body is `{"charged":N}`. |
| `400` | Valid signed message with invalid application input. |
| `403` | Current policy, grant, actor, or disclosure check denied the request. Unauthenticated input may receive a generic `403`. |
| `409` | Replay, authorized operation-ID conflict, or exhausted allowance. |
| `503` | Required authority or state is unavailable or held. |

The reference provider's signed failures are JSON objects with an `error` member of `invalid`, `denied`, `replay`, `conflict`, `budget`, or `held`, respectively. Carrier failures can include `405` for a method the route does not allow, `413` for excess content, `421` for an invalid service authority, `425` for early data, or `431` for excess headers. Those codes carry no authenticated commitment statement by themselves.

For a new charge, the resource binds a permit to the exact operation, holder, key, generation, intent hash, amount, account, service, project, policy, budget, current epoch and fence, and validity interval. The permit's expiration is at most five seconds from issue and no later than the grant or appraisal expiration. The `outcome` names the committed row, permit, original intent, actor, amount, and commitment time. In the local reference mapping, the state check, permit, charge row, and signed outcome share one durable SQLite transaction. Other persistence implementations can use the same wire protocol and MUST preserve the same effect, replay, and disclosure semantics.

## 9. W1 status and receipt compatibility

`POST /w1/status` uses the W1 profile identifier `http6-w1-00`, the canonical W1 JSON body, and the original W1 covered-component lists. The inquiry MUST be signed by the current authorized key of the original holder and carry fresh evidence. It uses a fresh `record`, the same `op`, the original normalized intent, a root-to-leaf `chain` of compact JWS strings, and an `appraisal` compact JWS string. Its exact request fields are `p`, `mode` equal to `lookup`, `record`, `op`, `holder`, `key`, `gen`, `intent`, `chain`, and `appraisal`. The lookup requires current lookup permission and may retrieve an outcome for a prior generation of the same holder when the authorization checks pass.

The W1 request covers `"@method" "@target-uri" "content-type" "content-digest"`. The W1 response covers `"@status" "content-type" "content-digest" "@method";req "@target-uri";req "content-digest";req`. Both use the `w1` label and the same ordered signature parameters and maximum time interval, with the W1 tag. The original W1 profile governs its body and evidence validation. [W1 wire and status binding](https://datatracker.ietf.org/doc/html/draft-rosario-http6-w1-profile-00#section-4)

The exact response fields are `p`, `code`, `op`, `recipient`, `requestRef`, and `evidence`. `recipient` is the verified inquiry signing key ID. `requestRef` is lower-case SHA-256 hex of the ASCII inquiry `Signature` field value, including the `w1=:` prefix and closing colon. A `200` `RECONCILED` response contains the original compact `outcome` object. Other status results in this mapping are `403` `DENIED`, `409` `CONFLICT` or `REPLAY`, and `503` `HELD`, each with null evidence. The client verifies the response signature, request association, and outcome signature and compares the outcome's operation, holder, root, service, account, project, intent hash, and units to the authorized inquiry. A lookup causes no charge and shares the replay namespace and authoritative operation store with the header binding.

## 10. Security boundaries and interoperability

- TLS supplies confidentiality and server authentication on each protected transport leg. HTTP6 application signatures preserve authenticity of their covered values across authorized TLS terminators that retain those values. TLS-terminating components can read the corresponding headers and body. Minimize access to signatures, context identities, and authority evidence in logs and telemetry.
- Authorization depends on the configured trust anchors, attested key custody, current authority and application policy, an authoritative clock, and durable state enforcement. The protocol authenticates the claims and checks the specified relationships. Assess the quality of human consent, runtime evidence, and commitment records within the deployment's trust model.
- A protected effect MUST be reachable only through an enforcement path checking equivalent authority and state, including any direct backend, alternate ingress, and asynchronous worker for that effect. A queue or privileged adapter must carry the verified authority context and enforce the current operation and replay constraints before commitment.
- A peer can implement this binding without the reference SDK, language, storage engine, proxy, or wire-test harness. A conformance claim names the carrier versions tested, the authority and resource configuration, and the exercised application mapping. A claim for the reference charge mapping also requires signed W1 receipt lookup. A local reciprocal run demonstrates wire and resource behavior under its tested configuration. Separate operators, custody of production credentials, and recovery across independent failure domains require evidence from those deployments.

The proposed HTTP field registration is `HTTP6-Authority`, applicable to HTTP, with a Dictionary value and end-to-end request semantics. `http6-w1-header-00` is a project draft profile tag carried in the signature parameters. HTTP versions and TLS application-protocol negotiation identifiers come from their respective standards.

## 11. Conformance material

This HTTP/1.1 representation of the positive vector has a 15-octet body. Send the body with no terminating newline. The same signed values apply to HTTP/2 and HTTP/3. The synthetic verification time is `1800000000`.

```http
POST /charge HTTP/1.1
Host: compute.example
Content-Type: application/json
Content-Length: 15
Content-Digest: sha-256=:40fGJZl9AbsHayxSEQ0Q1k5tly5FHQmKrJJ/RctQD7M=:
HTTP6-Authority: ctx="ctx-a", record="rec-918c", op="op-7841"
Signature-Input: w1=("@method" "@target-uri" "content-type" "content-digest" "http6-authority";sf);created=1800000000;expires=1800000030;keyid="a1";alg="ed25519";tag="http6-w1-header-00"
Signature: w1=:MM/H08/ksW393s4ZPPWEpy88kRLp0HOTG8M2gYT/V12/AR+jiaDXF+97lQ52KAF4ylRmTyCDQWstHX8VWHQ3Ag==:

{ "units" : 6 }
```

The [portable vector](vectors.json) specifies the fixture keys, target URI, exact body octets, headers, signature bases, and expected signed request and response. A verifier MUST reproduce the positive result with an independently derived base and reject cases that alter covered values, record scope, or trusted authority. The [pilot validation harness](test_pilot.py) exercises direct and TLS-proxied HTTP/1.1, HTTP/2, and HTTP/3 in both Python/Node wire directions, including stripped proof, tampering, replay, actual lost reply, authorized retry, and receipt verification. It also checks restart, revocation, and shared-budget concurrency against the reference ledger.
