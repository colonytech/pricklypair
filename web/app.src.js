import { startRegistration, startAuthentication } from '@simplewebauthn/browser';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { getPublicKeyAsync, signAsync } from '@noble/ed25519';

const $ = selector => document.querySelector(selector);
const workspace = $('#workspace');
const notice = $('#notice');
const encoder = new TextEncoder();

const base64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromBase64url = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

function show(message, error = false) {
  notice.textContent = message;
  notice.hidden = false;
  notice.classList.toggle('error', error);
}
function clear() {
  notice.hidden = true;
  notice.textContent = '';
}
function element(tag, text, props = {}) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  for (const [key, value] of Object.entries(props)) {
    if (key === 'class') e.className = value;
    else if (key === 'type') e.type = value;
    else if (key === 'value') e.value = value;
    else if (key === 'placeholder') e.placeholder = value;
    else if (key === 'autocomplete') e.autocomplete = value;
    else if (key === 'spellcheck') e.spellcheck = value;
    else e.setAttribute(key, value);
  }
  return e;
}
function appendText(text, cls = '') {
  const p = element('p', text);
  if (cls) p.className = cls;
  workspace.append(p);
  return p;
}
function action(text, work, isSecondary = false) {
  const button = element('button', text);
  if (isSecondary) button.className = 'secondary';
  button.addEventListener('click', async () => {
    clear();
    button.disabled = true;
    try { await work(); }
    catch (e) { show(e.message || String(e), true); }
    finally { button.disabled = false; }
  });
  return button;
}
function pair(name, value, field) {
  const row = element('div', null, { class: 'metric' });
  const output = element('strong', value);
  if (field) output.dataset.testid = field;
  row.append(element('span', name), output);
  workspace.append(row);
}
async function json(path, method = 'GET', body = null) {
  const response = await fetch(path, {
    method,
    headers: body === null ? undefined : { 'Content-Type': 'application/json' },
    body: body === null ? undefined : JSON.stringify(body),
    cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer'
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Request rejected');
  return data;
}
function diceInput() {
  const label = element('label', 'Your dice sequence / 50 or more rolls');
  const input = element('input', null, {
    type: 'password', placeholder: 'e.g. 16235…', autocomplete: 'off',
    spellcheck: 'false', minlength: '50', inputmode: 'numeric', 'aria-label': 'Dice rolls'
  });
  input.name = 'dice-rolls';
  workspace.append(label, input);
  appendText('Roll a fair six-sided die at least 50 times. Enter digits 1–6 only. The sequence remains in this browser. Keep it private and preserve your own offline backup.', 'fine');
  const counter = appendText('0 of 50 rolls · 50 more needed', 'fine');
  counter.setAttribute('aria-live', 'polite');
  input.addEventListener('input', () => {
    const rolls = input.value.replace(/[\\s-]/g, '');
    if (/[^1-6]/.test(rolls)) {
      counter.textContent = 'Use only digits 1–6. Spaces and hyphens are optional.';
      return;
    }
    counter.textContent = rolls.length < 50
      ? `${rolls.length} of 50 rolls · ${50 - rolls.length} more needed`
      : rolls.length <= 150
        ? `${rolls.length} rolls · ready to enroll`
        : `${rolls.length} rolls · maximum 150`;
  });
  return input;
}
function normalizedRolls(input) {
  const value = input.value.replace(/[\s-]/g, '');
  if (!/^[1-6]*$/.test(value)) throw new Error('Dice rolls must contain only digits 1–6.');
  if (value.length < 50) throw new Error(`${value.length} valid rolls entered; ${50 - value.length} additional fair dice rolls needed.`);
  if (value.length > 150) throw new Error('Maximum 150 dice rolls.');
  return value;
}
async function dicePrivateKey(rolls, saltText) {
  const salt = fromBase64url(saltText);
  return scryptAsync(encoder.encode('pricklypair.dice.v1\n' + rolls), salt,
    { N: 1 << 15, r: 8, p: 1, dkLen: 32 });
}
function startLabel(title, sub, step, mode) {
  $('#headline').textContent = title;
  $('#subhead').textContent = sub;
  $('#step').textContent = step;
  $('#mode').textContent = mode;
  workspace.replaceChildren();
  clear();
}
function pendingClaim(result) {
  workspace.replaceChildren();
  workspace.append(element('h2', 'Checkpoint recorded'));
  const done = element('p', 'Your physical checkpoint is pending local owner approval.', { class: 'completed' });
  workspace.append(done);
  pair('Checkpoint ID', result.checkpoint_id);
  const p = element('p', 'The worker owner can activate it by running:');
  workspace.append(p);
  workspace.append(element('pre', 'pricklypair approve ' + result.checkpoint_id));
  appendText('This enrollment link is now consumed. Your private key or dice sequence was not submitted.', 'fine');
}

async function invitePage(token) {
  const base = '/api/invites/' + token;
  const info = await json(base);
  const kind = info.kind === 'any' ? new URLSearchParams(location.search).get('kind') : info.kind;
  if (info.kind === 'any' && !['fido', 'passkey', 'dice'].includes(kind)) {
    startLabel('Choose your checkpoint.', 'One temporary link. Choose the physical or personal factor you control.', '02 / CHOOSE', 'UNIVERSAL INVITE');
    pair('Label', info.label);
    pair('Authority world', info.world);
    pair('Expires', new Date(info.expires * 1000).toLocaleString());
    const buttons = element('div', null, { class: 'actions' });
    for (const [type, text] of [['fido','FIDO security key'], ['passkey','iPhone / device passkey'], ['dice','50 fair dice rolls']]) {
      buttons.append(action(text, async () => {
        history.replaceState(null, '', '/i/' + token + '?kind=' + type);
        await invitePage(token);
      }));
    }
    workspace.append(buttons);
    appendText('Your checkpoint will be pending approval from the operator. This invitation may be claimed once.', 'fine');
    return;
  }
  const title = kind === 'dice' ? 'Add your dice checkpoint.'
    : kind === 'passkey' ? 'Add your phone passkey.' : 'Add your physical security key.';
  startLabel(title, 'One temporary link. One independent checkpoint. The worker records public verification data only.',
    '02 / ENROLL', kind.toUpperCase());
  pair('Label', info.label);
  pair('Authority world', info.world);
  pair('Expires', new Date(info.expires * 1000).toLocaleString());
  appendText('Registration is pending until the worker owner approves this checkpoint. The link is single-use and cannot authorize a session by itself.', 'fine');
  if (kind === 'dice') {
    const input = diceInput();
    const container = element('div', null, { class: 'actions' });
    container.append(action('Derive & enroll locally', async () => {
      const rolls = normalizedRolls(input);
      const options = await json(base + '/dice-options', 'POST', {});
      const key = await dicePrivateKey(rolls, options.salt);
      try {
        const pub = await getPublicKeyAsync(key);
        const signature = await signAsync(fromBase64url(options.challenge), key);
        const response = await json(base + '/dice-complete', 'POST', {
          salt: options.salt, public_key: base64url(pub), signature: base64url(signature)
        });
        input.value = '';
        pendingClaim(response);
      } finally { key.fill(0); input.value = ''; }
    }));
    workspace.append(container);
  } else {
    const container = element('div', null, { class: 'actions' });
    container.append(action(kind === 'fido' ? 'Connect security key' : 'Create iPhone / device passkey', async () => {
      if (!window.isSecureContext || !window.PublicKeyCredential)
        throw new Error('WebAuthn requires HTTPS or localhost and a compatible browser.');
      const optionsJSON = await json(base + '/options', 'POST', { kind });
      show('Your browser will request approval from the chosen authenticator.');
      const response = await startRegistration({ optionsJSON });
      const result = await json(base + '/complete', 'POST', response);
      pendingClaim(result);
    }));
    workspace.append(container);
  }
}

async function sessionPage(sid) {
  const base = '/api/sessions/' + sid;
  const data = await json(base);
  startLabel('Approve one exact operation.', 'The requester can share this link. Authority comes from fresh signatures by the required checkpoint holders.',
    '03 / AUTHORIZE', data.status.toUpperCase());
  pair('Audience', data.audience);
  pair('Effect SHA-256', data.effect_sha256);
  pair('Expires', new Date(data.expires * 1000).toLocaleString());
  const label = element('h3', 'Operation to authorize');
  workspace.append(label, element('pre', JSON.stringify(data.effect, null, 2)));
  workspace.append(element('h3', 'Required permission rule'));
  workspace.append(element('pre', JSON.stringify(data.policy, null, 2)));
  if (data.status === 'authorized') {
    workspace.append(element('p', 'AUTHORIZED. The local worker accepted the required checkpoint proofs.', { class: 'completed' }));
    pair('Verified checkpoints', (data.receipt?.checkpoint_ids || []).length);
    pair('Receipt SHA-256', data.receipt_sha256, 'receipt-sha256');
    pair('Latest zkqx delivery', data.delivery, 'delivery-status');
    appendText('Match the receipt digest on the receiving device. Delivery records a separate exchange after approval.', 'fine');
    workspace.append(action('Refresh delivery', () => sessionPage(sid), true));
    return;
  }
  if (data.status !== 'pending') {
    workspace.append(element('p', 'This session has closed or expired.', { class: 'warning' }));
    return;
  }
  workspace.append(element('h3', 'Available checkpoints'));
  if (!data.checkpoints.length) {
    appendText('The owner must enroll and approve at least one checkpoint before this request can be authorized.', 'fine');
    return;
  }
  for (const factor of data.checkpoints) {
    const row = element('div', null, { class: 'factor-row' });
    const label = element('div', null, { class: 'label' });
    label.append(element('strong', factor.label),
      element('small', factor.kind.toUpperCase() + (data.proofs.includes(factor.id) ? ' · APPROVED' : ' · AVAILABLE')));
    row.append(label, element('span', factor.device_type || factor.kind, { class: 'badge' }));
    workspace.append(row);
  }
  const other = data.checkpoints.some(x => ['fido', 'passkey'].includes(x.kind) && !data.proofs.includes(x.id));
  if (other) {
    const buttons = element('div', null, { class: 'actions' });
    buttons.append(action('Approve with FIDO / passkey', async () => {
      if (!window.isSecureContext || !window.PublicKeyCredential)
        throw new Error('WebAuthn requires HTTPS or localhost and a compatible browser.');
      const optionsJSON = await json(base + '/webauthn-options', 'POST', {});
      show('Confirm the session and operation through your authenticator.');
      const credential = await startAuthentication({ optionsJSON });
      const result = await json(base + '/webauthn-complete', 'POST', credential);
      if (result.status === 'authorized') show('Authorized. Refreshing the receipt.');
      else show('Checkpoint accepted. Additional independent approval required.');
      await sessionPage(sid);
    }));
    workspace.append(buttons);
  }
  const dice = data.checkpoints.filter(x => x.kind === 'dice' && !data.proofs.includes(x.id));
  if (dice.length) {
    workspace.append(element('div', null, { class: 'divider' }));
    const selectLabel = element('label', 'Dice checkpoint');
    const select = element('select');
    for (const row of dice) {
      const option = element('option', row.label + ' / ' + row.id.slice(0, 8));
      option.value = row.id;
      select.append(option);
    }
    workspace.append(selectLabel, select);
    const input = diceInput();
    const buttons = element('div', null, { class: 'actions' });
    buttons.append(action('Authorize with dice', async () => {
      const rolls = normalizedRolls(input);
      const options = await json(base + '/dice-options', 'POST', {});
      const factor = options.factors.find(x => x.id === select.value);
      if (!factor) throw new Error('Selected checkpoint unavailable');
      const key = await dicePrivateKey(rolls, factor.salt);
      try {
        const signature = await signAsync(fromBase64url(options.challenge), key);
        const result = await json(base + '/dice-complete', 'POST', {
          checkpoint_id: factor.id, signature: base64url(signature)
        });
        if (result.status === 'authorized') show('Authorized.');
        input.value = '';
        await sessionPage(sid);
      } finally { key.fill(0); input.value = ''; }
    }));
    workspace.append(buttons);
  }
  const bottom = element('div', null, { class: 'actions' });
  bottom.append(action('Refresh verification state', () => sessionPage(sid), true));
  workspace.append(bottom);
  appendText('The URL points to this operation. It is not a password or a private key. Completed sessions cannot be replayed.', 'fine');
}
(async () => {
  const segments = location.pathname.split('/').filter(Boolean);
  try {
    if (segments[0] === 'i' && segments[1]) await invitePage(segments[1]);
    else if (segments[0] === 's' && segments[1]) await sessionPage(segments[1]);
  } catch (error) {
    startLabel('This link is unavailable.', 'Enrollment and authorization links expire and are scoped to one worker.', 'CLOSED', 'NO ACTION');
    show(error.message || String(error), true);
  }
})();
