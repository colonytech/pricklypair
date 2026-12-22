// pricklypair browser E2E with a Chromium virtual FIDO authenticator.
// Exercise real enrollment, owner approval and receipt delivery across two local homes.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { launchBrowser } from './browser-runtime.mjs';
import assert from 'node:assert/strict';
import { openStore, initWorld, invite, createSession } from '../src/store.mjs';
import { createWorker } from '../src/server.mjs';

const exec = promisify(execFile);
async function cli(home, ...args) {
  const { stdout } = await exec(process.execPath, ['bin/pricklypair.js', ...args], {
    cwd: new URL('../', import.meta.url),
    env: { ...process.env, PRICKLYPAIR_HOME: home },
    timeout: 30_000
  });
  return stdout.trim();
}

const root = mkdtempSync(join(tmpdir(), 'pricklypair-browser-'));
const owner = join(root, 'owner');
const receiver = join(root, 'receiver');
const db = openStore(owner);
initWorld(db, 'browser e2e');
const server = createWorker({ db, host: 'localhost', port: 0 });
await once(server, 'listening');
const origin = 'http://localhost:' + server.address().port;
db.prepare('UPDATE worlds SET origin=?').run(origin);
let browser;
try {
  browser = await launchBrowser();
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', transport: 'usb', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true
    }
  });
  const invitation = invite(db, { kind: 'any', label: 'virtual physical key', ttl: 900 });
  await page.goto(invitation.url);
  await page.getByRole('button', { name: 'FIDO security key' }).click();
  await page.getByRole('button', { name: 'Connect security key' }).click();
  await page.getByText('Checkpoint recorded').waitFor({timeout:30000});
  const record = db.prepare('SELECT * FROM checkpoints WHERE status=?').get('pending');
  assert(record);
  assert.equal(record.kind, 'fido');
  assert(record.credential_id);
  assert(record.public_key);
  await cli(owner, 'approve', record.id);
  assert.equal(db.prepare('SELECT status FROM checkpoints WHERE id=?').get(record.id).status,'active');
  const request = createSession(db, {
    operation: 'remote-device-login', app: 'virtual browser fixture', intent: 'no assets'
  }, 'browser-e2e',300);
  await page.goto(request.url);
  await page.getByRole('button', { name: 'Approve with FIDO / passkey' }).click();
  await page.locator('#workspace .completed').filter({hasText: 'AUTHORIZED.'}).waitFor({timeout: 15_000});
  const session = db.prepare('SELECT * FROM sessions WHERE id=?').get(request.id);
  assert.equal(session.status,'authorized');
  const expected = createHash('sha256').update(session.receipt).digest('hex');
  const displayedHash = page.getByTestId('receipt-sha256');
  const displayedStatus = page.getByTestId('delivery-status');
  assert.equal(await displayedHash.textContent(), expected);

  // Keep the event loop free for the receiver's HTTP calls to this worker.
  const setup = await cli(receiver, 'zkqx', 'prepare');
  assert.match(setup, /^[A-Za-z0-9_-]{86}$/);
  const sent = JSON.parse(await cli(owner, 'zkqx', 'send', request.id, '--to', setup));
  assert.equal(sent.status, 'unconfirmed');
  assert.equal(sent.receipt_sha256, expected);
  assert.equal(new URL(sent.pickup).origin, origin);
  await page.reload();
  assert.equal(await displayedStatus.textContent(), 'unconfirmed');

  const received = JSON.parse(await cli(receiver, 'zkqx', 'receive', sent.pickup));
  assert.equal(received.status, 'confirmed');
  assert.equal(received.receipt_sha256, expected);
  const delivered = JSON.parse(await cli(owner, 'zkqx', 'status', sent.id));
  assert.equal(delivered.status, 'confirmed');
  assert.equal(delivered.receipt_sha256, expected);
  await page.reload();
  assert.equal(await displayedStatus.textContent(), 'confirmed');
  assert.equal(await displayedHash.textContent(), expected);
  const after = db.prepare('SELECT status, receipt FROM sessions WHERE id=?').get(request.id);
  assert.equal(after.status, 'authorized');
  assert.equal(after.receipt, session.receipt);
  const used = db.prepare('SELECT count(*) as n FROM proofs WHERE session_id=?').get(request.id).n;
  assert.equal(used,1);
  console.log(JSON.stringify({status:'PASS',scope:'BROWSER_FIDO_VIRTUAL_AUTHENTICATOR_E2E',
    real_webauthn_registration_verified:true, real_webauthn_assertion_verified:true,
    exact_operation_authorized:true, owner_cli_approval_required:true,
    passkey_or_fido_hardware_physically_present:false,proof_count:used,
    zkqx_delivery:'confirmed', separate_receiver_home:true, receipt_digest_matched:true,
    worker_origin:origin},null,2));
} finally {
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
  db.close();
  rmSync(root,{recursive:true,force:true});
}
