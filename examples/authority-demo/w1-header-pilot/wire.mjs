import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

export const PROFILE = 'http6-w1-header-00';

const CONTENT_TYPE = 'application/json';
const CACHE_CONTROL = 'private, no-store';
const MAX_TIME = 253402300799;
const MAX_AGE = 30;
const MAX_BODY = 65536;
const TARGET = /^https:\/\/([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?(\/[A-Za-z0-9._~/-]*)$/;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const REQUEST_COMPONENTS = [
  '"@method"', '"@target-uri"', '"content-type"', '"content-digest"', '"http6-authority";sf',
];
const RESPONSE_COMPONENTS = [
  '"@status"', '"content-type"', '"content-digest"', '"@method";req', '"@target-uri";req',
  '"content-digest";req', '"http6-authority";req;sf', '"signature-input";req;sf',
];
const NO_FRAMING_FIELDS = ['content-encoding', 'transfer-encoding', 'trailer', 'early-data'];
const IDENTIFIER = '[a-z0-9][a-z0-9-]{0,63}';
const AUTHORITY = new RegExp(`^ctx="(${IDENTIFIER})"[ \\t]*,[ \\t]*record="(${IDENTIFIER})"[ \\t]*,[ \\t]*op="(${IDENTIFIER})"$`);
const PARAMETER_END = new RegExp(`;created=(0|[1-9][0-9]{0,11});expires=(0|[1-9][0-9]{0,11});keyid="(${IDENTIFIER})";alg="ed25519";tag="${PROFILE}"$`);

function require(condition, message) {
  if (!condition) throw new Error(message);
}

function identifier(value) {
  return typeof value === 'string' && value.length <= 64 && /^[a-z0-9]/.test(value) && !/[^a-z0-9-]/.test(value);
}

function timestamp(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= MAX_TIME;
}

function validateTarget(target) {
  const match = typeof target === 'string' && target.length <= 2048 ? TARGET.exec(target) : null;
  require(match && match[0] === target, 'invalid HTTPS target');
  const [, host, port, path] = match;
  const labels = host.split('.');
  require(labels.every(label => HOST_LABEL.test(label)) && /^[a-z]/.test(labels.at(-1)), 'invalid DNS hostname');
  require(port === undefined || (port !== '443' && Number(port) <= 65535), 'invalid HTTPS port');
  require(!path.split('/').some(segment => segment === '.' || segment === '..'), 'invalid path segment');
}

function validateBody(body) {
  require(Buffer.isBuffer(body) && body.length > 0 && body.length <= MAX_BODY, 'invalid body size');
}

function digestField(body) {
  return `sha-256=:${createHash('sha256').update(body).digest('base64')}:`;
}

function field(headers, name) {
  const values = Object.hasOwn(headers, name) ? headers[name] : undefined;
  require(Array.isArray(values) && values.length === 1 && typeof values[0] === 'string', `missing or duplicate ${name}`);
  return values[0];
}

function checkFields(headers, body, digest) {
  require(headers && typeof headers === 'object' && !Array.isArray(headers), 'invalid HTTP fields');
  require(Object.keys(headers).every(name => name === name.toLowerCase()), 'noncanonical HTTP field name');
  require(NO_FRAMING_FIELDS.every(name => !Object.hasOwn(headers, name)), 'unsupported HTTP framing');
  if (Object.hasOwn(headers, 'content-length')) {
    require(field(headers, 'content-length') === String(body.length), 'invalid content length');
  }
  require(field(headers, 'content-type') === CONTENT_TYPE, 'invalid content type');
  require(field(headers, 'content-digest') === digest, 'body digest mismatch');
}

function serializeAuthority({ ctx, record, op }) {
  require([ctx, record, op].every(identifier), 'invalid authority identifier');
  return `ctx="${ctx}", record="${record}", op="${op}"`;
}

function readAuthority(value) {
  const match = AUTHORITY.exec(value);
  require(match && match[0] === value, 'invalid authority dictionary');
  const [, ctx, record, op] = match;
  return { ctx, record, op, authority: serializeAuthority({ ctx, record, op }) };
}

function parameters(components, created, expires, kid) {
  return `(${components.join(' ')});created=${created};expires=${expires};keyid="${kid}";alg="ed25519";tag="${PROFILE}"`;
}

function signatureBase(components, values, params) {
  const lines = components.map((name, index) => `${name}: ${values[index]}`);
  lines.push(`"@signature-params": ${params}`);
  return Buffer.from(lines.join('\n'), 'utf8');
}

function requestValues({ method, target, digest, authority }) {
  return [method, target, CONTENT_TYPE, digest, authority];
}

function responseValues(status, digest, request) {
  return [String(status), CONTENT_TYPE, digest, request.method, request.target, request.digest,
    request.authority, request.signatureInput];
}

function signedFields(components, values, kid, now, privateKey) {
  const expires = now + MAX_AGE;
  require(identifier(kid) && timestamp(now) && timestamp(expires), 'invalid signing parameters');
  require(privateKey?.type === 'private' && privateKey.asymmetricKeyType === 'ed25519', 'invalid signing key');
  const params = parameters(components, now, expires, kid);
  const signature = sign(null, signatureBase(components, values, params), privateKey).toString('base64');
  const signatureInput = `w1=${params}`;
  return { created: now, expires, signatureInput, signature: `w1=:${signature}:` };
}

function fromBase64(value) {
  require(typeof value === 'string', 'invalid base64 value');
  const output = Buffer.from(value, 'base64');
  require(output.toString('base64') === value, 'noncanonical base64');
  return output;
}

function verifySignedFields(headers, components, values, now, keyFor) {
  const signatureInput = field(headers, 'signature-input');
  const parsed = PARAMETER_END.exec(signatureInput);
  require(parsed && timestamp(now), 'invalid signature parameters');
  const [, start, end, kid] = parsed;
  const created = Number(start);
  const expires = Number(end);
  const params = parameters(components, created, expires, kid);
  require(signatureInput === `w1=${params}` && timestamp(created) && timestamp(expires) &&
    created <= now && now < expires && expires - created <= MAX_AGE, 'invalid signature coverage or lifetime');
  const signature = field(headers, 'signature');
  const encoded = /^w1=:([A-Za-z0-9+/=]{88}):$/.exec(signature);
  require(encoded && encoded[0] === signature, 'invalid signature field');
  const bytes = fromBase64(encoded[1]);
  const publicKey = keyFor(kid);
  require(publicKey?.type === 'public' && publicKey.asymmetricKeyType === 'ed25519', 'untrusted signing key');
  require(bytes.length === 64 && verify(null, signatureBase(components, values, params), publicKey, bytes), 'HTTP signature failed');
  return { kid, created, expires, signatureInput };
}

export function signRequest({ target, body, ctx, record, op, kid, now, privateKey }) {
  validateTarget(target);
  validateBody(body);
  const authority = serializeAuthority({ ctx, record, op });
  const digest = digestField(body);
  const request = { method: 'POST', target, body, ctx, record, op, kid, digest, authority };
  const { created, expires, signatureInput, signature } = signedFields(
    REQUEST_COMPONENTS, requestValues(request), kid, now, privateKey,
  );
  return { ...request, created, expires, signatureInput, headers: {
    'content-type': [CONTENT_TYPE],
    'content-digest': [digest],
    'http6-authority': [authority],
    'signature-input': [signatureInput],
    signature: [signature],
  } };
}

export function verifyRequest({ target, method, headers, body, now, publicKeys }) {
  require(method === 'POST', 'invalid method');
  validateTarget(target);
  validateBody(body);
  const digest = digestField(body);
  checkFields(headers, body, digest);
  const authority = readAuthority(field(headers, 'http6-authority'));
  const request = { method, target, headers, body, digest, ...authority };
  const signed = verifySignedFields(headers, REQUEST_COMPONENTS, requestValues(request), now,
    kid => Object.hasOwn(publicKeys, kid) ? publicKeys[kid] : undefined);
  return { ...request, ...signed };
}

function validateResponse(status, body, request) {
  require(Number.isInteger(status) && status >= 200 && status <= 599 &&
    (status < 300 || status >= 400), 'invalid response status');
  validateBody(body);
  require(request?.method === 'POST' && typeof request.signatureInput === 'string', 'missing request binding');
}

export function signResponse({ status, body, request, kid, now, privateKey }) {
  validateResponse(status, body, request);
  const digest = digestField(body);
  const { created, expires, signatureInput, signature } = signedFields(
    RESPONSE_COMPONENTS, responseValues(status, digest, request), kid, now, privateKey,
  );
  return { status, body, kid, digest, created, expires, signatureInput, headers: {
    'cache-control': [CACHE_CONTROL],
    'content-type': [CONTENT_TYPE],
    'content-digest': [digest],
    'signature-input': [signatureInput],
    signature: [signature],
  } };
}

export function verifyResponse({ status, headers, body, request, now, kid, publicKey }) {
  validateResponse(status, body, request);
  const digest = digestField(body);
  checkFields(headers, body, digest);
  require(field(headers, 'cache-control') === CACHE_CONTROL, 'invalid response cache policy');
  const signed = verifySignedFields(headers, RESPONSE_COMPONENTS, responseValues(status, digest, request), now,
    actualKid => actualKid === kid ? publicKey : undefined);
  return { status, headers, body, digest, ...signed };
}

const commands = {
  'sign-request'(input) {
    const privateKey = createPrivateKey({ key: input.privateKey, format: 'jwk' });
    const request = signRequest({ ...input, body: fromBase64(input.body), privateKey });
    return { ok: true, request: { ...request, body: request.body.toString('base64') } };
  },
  'verify-request'(input) {
    const publicKeys = Object.fromEntries(Object.entries(input.publicKeys).map(([kid, key]) =>
      [kid, createPublicKey({ key, format: 'jwk' })]));
    const { body, headers, ...request } = verifyRequest({ ...input, body: fromBase64(input.body), publicKeys });
    return { ok: true, request };
  },
  'sign-response'(input) {
    const privateKey = createPrivateKey({ key: input.privateKey, format: 'jwk' });
    const response = signResponse({ ...input, body: fromBase64(input.body), privateKey });
    return { ok: true, response: { ...response, body: response.body.toString('base64') } };
  },
  'verify-response'(input) {
    const publicKey = createPublicKey({ key: input.publicKey, format: 'jwk' });
    verifyResponse({ ...input, body: fromBase64(input.body), publicKey });
    return { ok: true };
  },
};

async function runCLI(command) {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    let result;
    try {
      result = command(JSON.parse(line));
    } catch {
      result = { ok: false };
    }
    process.stdout.write(`${JSON.stringify(result)}\n`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url) &&
    Object.hasOwn(commands, process.argv[2])) {
  await runCLI(commands[process.argv[2]]);
}
