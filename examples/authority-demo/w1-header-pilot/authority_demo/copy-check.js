const TARGET = 'https://compute.example/charge';
const CHANGED_TARGET = 'https://other.example/charge';
const BODY = '{"units":6}';
const CHANGED_BODY = '{"units":7}';
const BODY_BASE64 = 'eyJ1bml0cyI6Nn0=';
const MEDIA_TYPE = 'application/json';
const AUTHORITY = 'ctx="ctx-a", record="record-charge-a", op="charge-a"';
const WORKER_A_PUBLIC_KEY = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: 'zmxLt9SToolpg5LZY3GybbvxREIfApiZEW4Y9ePA48E',
};
const COMPONENTS = ['"@method"', '"@target-uri"', '"content-type"', '"content-digest"', '"http6-authority";sf'];
const SIGNATURE_PARAMS = `(${COMPONENTS.join(' ')});created=1800000000;expires=1800000030;keyid="a1";alg="ed25519";tag="http6-w1-header-00"`;
const UNSUPPORTED_HEADERS = ['content-encoding', 'transfer-encoding', 'trailer', 'early-data'];

function oneHeader(headers, name) {
  const values = Object.hasOwn(headers, name) ? headers[name] : undefined;
  return Array.isArray(values) && values.length === 1 && typeof values[0] === 'string' ? values[0] : undefined;
}

function signedCommit(request) {
  if (request?.method !== 'POST' || request.target !== TARGET || request.body !== BODY_BASE64) return null;
  const { headers } = request;
  if (!headers || Array.isArray(headers) || typeof headers !== 'object'
      || Object.keys(headers).some((name) => name !== name.toLowerCase())
      || UNSUPPORTED_HEADERS.some((name) => Object.hasOwn(headers, name))
      || (Object.hasOwn(headers, 'content-length') && oneHeader(headers, 'content-length') !== String(BODY.length))
      || oneHeader(headers, 'content-type') !== MEDIA_TYPE
      || oneHeader(headers, 'signature-input') !== `w1=${SIGNATURE_PARAMS}`) return null;

  const authority = oneHeader(headers, 'http6-authority');
  const digest = oneHeader(headers, 'content-digest');
  const signatureField = oneHeader(headers, 'signature');
  const signature = /^w1=:([A-Za-z0-9+/]{86}==):$/.exec(signatureField ?? '');
  if (authority?.replace(/[ \t]*,[ \t]*/g, ', ') !== AUTHORITY
      || !/^sha-256=:[A-Za-z0-9+/]{43}=:$/.test(digest ?? '') || !signature || signature[0] !== signatureField) return null;

  const bytes = atob(signature[1]);
  if (btoa(bytes) !== signature[1]) return null;
  return { digest, signature: Uint8Array.from(bytes, (octet) => octet.charCodeAt(0)) };
}

async function contentDigest(subtle, bytes) {
  const hash = new Uint8Array(await subtle.digest('SHA-256', bytes));
  return `sha-256=:${btoa(String.fromCharCode(...hash))}:`;
}

function signatureBase(encoder, target, digest) {
  const values = ['POST', target, MEDIA_TYPE, digest, AUTHORITY];
  const fields = COMPONENTS.map((component, index) => `${component}: ${values[index]}`);
  fields.push(`"@signature-params": ${SIGNATURE_PARAMS}`);
  return encoder.encode(fields.join('\n'));
}

/** Verify the fixed synthetic commit and check two offline copies using its captured signature. */
export async function checkCapturedCopy(request) {
  const result = {
    status: 'invalid',
    passed: false,
    original: { method: 'POST', target: TARGET, body: BODY, digestValid: null, signatureValid: null },
    changedAmount: { body: CHANGED_BODY, digestMatches: null, recomputedDigestSignatureValid: null },
    changedTarget: { target: CHANGED_TARGET, signatureValid: null },
  };
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof TextEncoder !== 'function' || typeof atob !== 'function' || typeof btoa !== 'function'
      || typeof Object.hasOwn !== 'function') {
    return { ...result, status: 'unavailable' };
  }
  const captured = signedCommit(request);
  if (!captured) return result;

  try {
    const encoder = new TextEncoder();
    const originalBytes = Uint8Array.from(atob(request.body), (octet) => octet.charCodeAt(0));
    const [key, originalDigest] = await Promise.all([
      subtle.importKey('jwk', WORKER_A_PUBLIC_KEY, 'Ed25519', false, ['verify']),
      contentDigest(subtle, originalBytes),
    ]);
    const verify = (target, digest) => subtle.verify('Ed25519', key, captured.signature, signatureBase(encoder, target, digest));
    result.original.digestValid = originalDigest === captured.digest;
    result.original.signatureValid = await verify(TARGET, captured.digest);
    if (!result.original.digestValid || !result.original.signatureValid) return result;

    const changedDigest = await contentDigest(subtle, encoder.encode(CHANGED_BODY));
    result.changedAmount.digestMatches = changedDigest === captured.digest;
    [result.changedAmount.recomputedDigestSignatureValid, result.changedTarget.signatureValid] = await Promise.all([
      verify(TARGET, changedDigest),
      verify(CHANGED_TARGET, captured.digest),
    ]);
    result.status = 'checked';
    result.passed = result.changedAmount.digestMatches === false
      && result.changedAmount.recomputedDigestSignatureValid === false && result.changedTarget.signatureValid === false;
    return result;
  } catch {
    return { ...result, status: 'unavailable' };
  }
}
