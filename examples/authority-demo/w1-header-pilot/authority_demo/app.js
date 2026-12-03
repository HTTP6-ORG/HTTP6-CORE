'use strict';

const byId = (id) => document.getElementById(id);
const load = byId('load-approval');
const advance = byId('advance-step');
const download = byId('download-evidence');
const list = byId('case-list');
const announcement = byId('status-message');
const checkCopy = byId('check-copied-request');
const statePath = './api/state';
const stepPath = './api/step';
let current = { runId: null, events: [], next: null };
let pending = false;
let copyRunId = null;

const outcomes = {
  COMMITTED: 'Charge committed',
  DENIED: 'Request denied',
  BUDGET: 'Shared budget denied the charge',
  REPLAY: 'Replay rejected',
  RECONCILED: 'Original outcome recovered',
  HELD: 'Request held',
  CONFLICT: 'Operation conflict',
};

const headerLabels = {
  'http6-authority': 'HTTP6-Authority',
  'content-type': 'Content-Type',
  'content-length': 'Content-Length',
  'content-digest': 'Content-Digest',
  'signature-input': 'Signature-Input',
  'signature': 'Signature',
};

function item(tag, text) {
  const element = document.createElement(tag);
  if (text != null) element.textContent = text;
  return element;
}

function facts(target, values) {
  target.replaceChildren();
  for (const [name, value] of values) {
    if (value != null && value !== '') target.append(item('dt', name), item('dd', value));
  }
}

function showStatus(message, error = false) {
  announcement.textContent = message;
  announcement.dataset.error = String(error);
}

function controls() {
  load.disabled = pending;
  load.textContent = current.runId ? 'Start a new run' : 'Load demo approval';
  advance.disabled = pending || !current.next;
  advance.textContent = current.next?.label || (current.runId ? 'Run complete' : 'Send next request');
  download.hidden = current.events.length === 0;
}

function bodyText(value) {
  if (value == null || value === '') return '';
  try {
    const bytes = Uint8Array.from(atob(value), (letter) => letter.charCodeAt(0));
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return '(Body is available as Base64 in the evidence.)';
  }
}

function bodyJSON(text) {
  try {
    return JSON.parse(text);
  } catch {
    return {};
  }
}

function capturedHeaders(request) {
  return new Map(Object.entries(request?.headers || {}).map(([name, values]) => [
    name.toLowerCase(), Array.isArray(values) ? values : [values],
  ]));
}

function headerRow(label) {
  const row = item('div');
  row.append(item('dt', label), item('dd'));
  return row;
}

function renderHeaders(target, headers) {
  const authority = headers.get('http6-authority');
  const fields = [...headers].filter(([name]) => name !== 'http6-authority');
  if (authority) fields.unshift(['http6-authority', authority]);
  target.replaceChildren(...fields.map(([name, values]) => {
    const label = Object.hasOwn(headerLabels, name) ? headerLabels[name] : name;
    const row = headerRow(label);
    if (name === 'http6-authority') row.dataset.authority = 'true';
    const value = row.lastElementChild;
    const text = values.join('\n');
    if (name === 'signature' || name === 'signature-input') {
      const details = item('details');
      details.append(item('summary', `Show ${label} value`), item('code', text));
      value.append(details);
    } else {
      value.append(item('code', text));
    }
    return row;
  }));
}

function comparisonOutcome(event) {
  const decision = [event.response?.status == null ? null : `HTTP ${event.response.status}`, event.audit?.decision]
    .filter(Boolean).join(' · ');
  const balance = event.effect?.after?.balance;
  return [decision && `${decision}.`, summarizeEffect(event.effect),
    balance == null ? null : `${balance} credits available.`].filter(Boolean).join(' ');
}

function renderReplay(events) {
  const replay = events.find(event => event.step === 'replay');
  byId('copy-replay-result').textContent = replay ? comparisonOutcome(replay)
    : 'Choose Repeat Worker A’s exact request to see the receiving service’s decision.';
  if (copyRunId === current.runId) return;
  copyRunId = current.runId;
  checkCopy.disabled = false;
  byId('copy-check-status').textContent = '';
  byId('copy-check-results').hidden = true;
}

function renderComparison(events) {
  const unsigned = events.find(event => event.step === 'missing-proof');
  const signed = events.find(event => event.step === 'commit');
  const ready = Boolean(unsigned?.request && signed?.request);
  byId('request-comparison').hidden = !ready;
  byId('comparison-jump').hidden = !ready;
  renderReplay(events);
  if (!ready) return;

  const first = unsigned.request;
  const second = signed.request;
  const before = capturedHeaders(first);
  const after = capturedHeaders(second);
  const fields = [
    ['Method', first.method, second.method],
    ['Exact destination', first.target, second.target],
    ['Content-Type', before.get('content-type')?.join('\n'), after.get('content-type')?.join('\n')],
    ['Exact JSON body', bodyText(first.body), bodyText(second.body), first.body === second.body],
  ];
  const sameRequest = fields.every(([, a, b, equal]) => equal ?? a === b);
  byId('comparison-request-title').textContent = sameRequest ? 'Unchanged captured fields' : 'Captured request fields';
  byId('comparison-request').replaceChildren(...fields.map(([label, a, b, equal]) => {
    const row = headerRow(label);
    const value = row.lastElementChild;
    if (equal ?? a === b) {
      value.append(item('code', a));
    } else {
      value.append(item('span', 'Unsigned request'), item('code', a),
        item('span', 'Signed request'), item('code', b));
    }
    return row;
  }));
  renderHeaders(byId('comparison-headers'), new Map([...after].filter(([name]) => !before.has(name))));
  byId('comparison-unsigned-outcome').textContent = comparisonOutcome(unsigned);
  byId('comparison-signed-outcome').textContent = comparisonOutcome(signed);
  byId('comparison-policy').textContent = unsigned.audit?.reason === 'missing-proof' &&
    signed.audit?.decision === 'COMMITTED' && signed.audit?.authorityVerified
    ? 'The receiving service required verified authority. It denied the unsigned request and committed the signed charge after checking the grant, current policy, and available credits.'
    : 'The captured decisions and ledger observations show how the receiving service enforced its policy.';
}

async function tryCopiedRequest() {
  const runId = current.runId;
  const charge = current.events.find(event => event.step === 'commit');
  if (!charge?.request || checkCopy.disabled) return;
  const status = byId('copy-check-status');
  const results = byId('copy-check-results');
  checkCopy.disabled = true;
  status.textContent = 'Checking the captured request in this browser.';
  results.hidden = true;
  try {
    const { checkCapturedCopy } = await import('./copy-check.js');
    const result = await checkCapturedCopy(charge.request);
    if (runId !== current.runId) return;
    if (result.status !== 'checked') {
      status.textContent = result.status === 'unavailable'
        ? 'Local signature verification requires a browser with Web Crypto Ed25519 support.'
        : 'The captured charge could not be checked.';
      return;
    }
    const { original, changedAmount, changedTarget } = result;
    const rows = [
      ['Original signed charge', original.body,
        `Captured digest ${original.digestValid ? 'matches' : 'fails'}. Signature ${original.signatureValid ? 'verifies' : 'fails'}.`],
      ['Copy with changed amount', changedAmount.body,
        `Captured digest ${changedAmount.digestMatches ? 'matches' : 'fails'}. With a recomputed digest, the captured signature ${changedAmount.recomputedDigestSignatureValid ? 'verifies' : 'fails'}.`],
      ['Copy with changed destination', changedTarget.target,
        `The body stays the same. The captured signature ${changedTarget.signatureValid ? 'verifies' : 'fails'} for this destination.`],
    ];
    results.replaceChildren(...rows.map(([label, sample, message]) => {
      const row = headerRow(label);
      row.lastElementChild.append(item('code', sample), item('p', message));
      return row;
    }));
    results.hidden = false;
    status.textContent = result.passed ? 'Local integrity checks passed.' : 'The local checks returned an unexpected result.';
  } catch {
    if (runId === current.runId) status.textContent = 'The local integrity checker could not load. Try again.';
  } finally {
    if (runId === current.runId) {
      checkCopy.disabled = false;
      if (document.activeElement === document.body) checkCopy.focus({ preventScroll: true });
    }
  }
}

function renderApproval(approval, evidence) {
  byId('approval-empty').hidden = Boolean(approval);
  byId('approval-live').hidden = !approval;
  if (!approval) return;
  facts(byId('approval-summary'), [
    ['Approver', approval.subject],
    ['Project', approval.project],
    ['Service', approval.service],
    ['Purpose', approval.purpose],
    ['Account', approval.account],
    ['Shared limit', approval.limit == null ? null : `${approval.limit} credits`],
    ['Budget', approval.budget],
    ['Root grant', approval.root],
    ['Trusted issuer', approval.issuer],
  ]);
  byId('worker-list').replaceChildren(...(approval.workers || []).map((worker) => {
    const row = item('li');
    row.append(
      item('strong', worker.holder),
      item('span', `Key ${worker.key} · Generation ${worker.generation} · Grant ${worker.grant}`),
    );
    if (worker.per != null || worker.actions?.length) {
      const constraints = [worker.per == null ? null : `${worker.per} per operation`,
        worker.actions?.join(', ')].filter(Boolean);
      row.append(item('br'), item('span', constraints.join(' · ')));
    }
    return row;
  }));
  byId('approval-evidence').hidden = !evidence;
  byId('approval-bytes').textContent = evidence ? JSON.stringify(evidence, null, 2) : '';
}

function renderLedger(ledger) {
  const summary = byId('ledger-summary');
  byId('ledger-empty').hidden = Boolean(ledger);
  summary.hidden = !ledger;
  if (!ledger) return;
  summary.replaceChildren(...[
    ['Credits available', ledger.balance],
    ['Credits charged', ledger.charged],
    ['Charge rows', ledger.count],
  ].map(([label, value]) => {
    const stat = item('div');
    stat.append(item('dt', label), item('dd', value ?? 'Unknown'));
    return stat;
  }));
}

function explain(audit) {
  const { reason, details = {}, intent } = audit;
  const count = details.requested ?? intent?.units;
  switch (reason) {
    case 'missing-proof':
      return 'The service requires a signed authority proof for this operation.';
    case 'invalid-proof':
      return 'The service could not verify a signature for this request.';
    case 'per-operation-limit':
      if (details.limit != null && count != null) {
        return `The verified grant allows ${details.limit} credits per operation. This request asked for ${count}.`;
      }
      return 'The request exceeds its verified grant’s per-operation limit.';
    case 'shared-budget':
      if (details.available != null && count != null) {
        return `Only ${details.available} credits remained in the shared pool. This request asked for ${count}.`;
      }
      return 'The shared pool had insufficient credits for this charge.';
    case 'committed':
      return 'The current grant and the shared allowance permitted the charge.';
    case 'replay':
      return 'The service had already consumed this signed request record.';
    case 'outcome-recovered':
      return 'The service found the original outcome for this authorized inquiry.';
    case 'revoked':
      return 'The service found that the demo authority had been revoked.';
    default:
      return reason ? `The receiver recorded ${reason}.` : 'The receiver supplied no further policy detail.';
  }
}

function summarizeEffect(effect) {
  const { before, after } = effect || {};
  if (!before || !after) return 'Ledger observation unavailable';
  const beforeCount = before.count ?? before.charges?.length;
  const afterCount = after.count ?? after.charges?.length;
  if (beforeCount == null || afterCount == null) return 'Charge count unavailable';
  if (beforeCount === afterCount) {
    return `No new charge. ${afterCount} charge ${afterCount === 1 ? 'row' : 'rows'} after the request.`;
  }
  return `${afterCount - beforeCount} new charge ${afterCount - beforeCount === 1 ? 'row' : 'rows'}.`;
}

function renderLineage(caller) {
  byId('caller-lineage').hidden = !caller;
  if (!caller) return;
  const lines = [
    ['Synthetic approval', current.approval?.subject],
    ['Issuer and root grant', [caller.issuer, caller.root].filter(Boolean).join(' · ')],
    ['Delegated grant and worker', [caller.grant, caller.holder].filter(Boolean).join(' · ')],
  ];
  byId('lineage-list').replaceChildren(...lines.filter(([, value]) => value).map(([label, value]) => {
    const row = item('li');
    row.append(item('strong', label), item('span', value));
    return row;
  }));
}

function renderEvent(event) {
  byId('request-empty').hidden = Boolean(event);
  byId('request-live').hidden = !event;
  byId('receiver-live').hidden = !event;
  if (!event) return;

  const { request, response, effect, evidence, transport, verification = {}, audit = {} } = event;
  const { intent, caller, decision } = audit;
  const requestBody = bodyText(request?.body);
  const body = bodyJSON(requestBody);
  const isLookup = request?.target?.endsWith('/w1/status');
  const displayAction = isLookup ? 'Status inquiry' : intent?.action || 'Charge';
  const headers = capturedHeaders(request);
  const authority = headers.get('http6-authority')?.join(', ');
  const operation = evidence?.operation ?? intent?.operation ?? intent?.op ?? audit.operation ?? body?.op
    ?? authority?.match(/\bop="([^"]+)"/)?.[1];
  const record = evidence?.record ?? intent?.record ?? audit.record ?? body?.record
    ?? authority?.match(/\brecord="([^"]+)"/)?.[1];
  const amount = intent?.units ?? body?.intent?.units ?? body?.units;

  byId('selected-request-title').textContent = event.title;
  facts(byId('request-summary'), [
    ['Action', displayAction],
    ['Destination', [request?.method, request?.target].filter(Boolean).join(' ')],
    ['Project', intent?.project],
    [isLookup ? 'Credits in original request' : 'Requested credits', amount],
    ['JSON payload', isLookup ? null : requestBody],
    ['Operation ID', operation],
    ['Record ID', record],
  ]);
  renderHeaders(byId('request-header-log'), headers);
  const headerNote = byId('request-header-note');
  headerNote.hidden = Boolean(authority);
  headerNote.textContent = isLookup && audit.authenticated
    ? 'The status inquiry carries its W1 authority evidence in the signed body.'
    : 'HTTP6-Authority absent in the captured request.';
  byId('wire-bytes').textContent = JSON.stringify({
    request: { ...request, bodyText: requestBody },
    response: { ...response, bodyText: bodyText(response?.body) },
  }, null, 2);

  byId('decision-title').textContent = outcomes[decision] || decision || 'Decision unavailable';
  byId('decision-reason').textContent = explain(audit);
  byId('decision').dataset.tone = decision === 'COMMITTED' || decision === 'RECONCILED'
    ? 'allow' : decision === 'HELD' ? 'hold' : 'deny';
  facts(byId('audit-summary'), [
    ['Authentication', audit.authenticated ? 'Request signature verified' : 'Caller unverified'],
    ['Authority', audit.authorityVerified ? 'Grant chain verified' : 'Grant chain unverified'],
    ['Caller', caller?.holder ?? 'Unverified'],
    ['Signing key', caller?.key],
    ['Key generation', caller?.generation],
    ['Authority context', caller?.context],
    ['Transport', transport?.http && transport?.tls ? `HTTP/${transport.http} over ${transport.tls}` : null],
    ['HTTP status', response?.status],
    ['Effect', summarizeEffect(effect)],
    ['Credits before', effect?.before?.balance],
    ['Credits after', effect?.after?.balance],
    ['Response signature', verification.response === true ? 'Verified' : null],
    ['Outcome receipt', verification.receipt === true ? 'Verified' : null],
  ]);
  renderLineage(caller);
  byId('decision-bytes').textContent = JSON.stringify({ audit, effect, verification, evidence }, null, 2);
}

function select(index) {
  [...list.querySelectorAll('button')].forEach((button, position) => {
    button.setAttribute('aria-pressed', String(position === index));
  });
  renderEvent(current.events[index]);
}

function render(state) {
  current = state;
  renderApproval(state.approval, state.approvalEvidence);
  renderLedger(state.ledger);
  renderComparison(state.events);
  list.replaceChildren(...state.events.map((event, index) => {
    const row = item('li');
    const button = item('button');
    button.type = 'button';
    button.append(item('span', event.title));
    if (event.response?.status != null) {
      const status = item('span', `HTTP ${event.response.status}`);
      status.className = 'case-status';
      button.append(status);
    }
    button.addEventListener('click', () => {
      select(index);
      const decision = outcomes[event.audit?.decision] || 'Receiver decision recorded';
      showStatus(`${event.title}. ${decision}.`);
    });
    row.append(button);
    return row;
  }));
  select(state.events.length - 1);
  controls();
}

async function update(path, method = 'GET') {
  if (pending) return;
  const initiator = document.activeElement;
  pending = true;
  controls();
  showStatus(method === 'GET' ? 'Reading demo state.' : 'Waiting for the receiving service.');
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (path === stepPath && current.runId) {
      headers['If-Match'] = `"${current.runId}-${current.events.length}"`;
    }
    const options = method === 'GET' ? { cache: 'no-store' } : {
      method,
      headers,
      body: '{}',
    };
    const response = await fetch(path, options);
    const state = await response.json().catch(() => null);
    if (!response.ok) {
      if (path === stepPath && response.status === 409) {
        const latest = await fetch(statePath, { cache: 'no-store' }).then(reply => reply.json()).catch(() => null);
        if (Array.isArray(latest?.events)) render(latest);
      }
      if (path === statePath && response.status === 503) {
        throw new Error('The live demo is temporarily unavailable. Try Load demo approval or read the recorded walkthrough.');
      }
      throw new Error(state?.error || `The demo returned HTTP ${response.status}.`);
    }
    if (!Array.isArray(state?.events)) throw new Error('The demo returned an unexpected state.');
    render(state);
    const event = state.events.at(-1);
    if (event) {
      const decision = outcomes[event.audit?.decision] || 'Receiver decision recorded';
      showStatus(`${decision}. ${state.ledger?.balance ?? 'Unknown'} credits available.`);
    } else {
      showStatus(state.runId ? 'Synthetic approval loaded. Send the first request.' : 'Ready to load the synthetic approval.');
    }
  } catch (error) {
    showStatus(error instanceof Error ? error.message : 'Could not connect to the demo.', true);
  } finally {
    pending = false;
    controls();
    if (document.activeElement === document.body && (initiator === load || initiator === advance)) {
      const target = initiator.disabled ? download : initiator;
      target.focus({ preventScroll: true });
    }
  }
}

load.addEventListener('click', () => update('./api/run', 'POST'));
advance.addEventListener('click', () => update(stepPath, 'POST'));
checkCopy.addEventListener('click', tryCopiedRequest);
update(statePath);
