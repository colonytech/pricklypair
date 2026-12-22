import http from 'node:http';
import { initDelivery, latestDelivery, readFrame, acknowledge, expire } from './delivery.mjs';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { verifyAsync as verifyEd25519 } from '@noble/ed25519';
import { activate as activateAgent, useGrant as useAgentGrant } from './agent.mjs';
import { generateRegistrationOptions, verifyRegistrationResponse,
         generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { openStore, home, now, random, digest, b64, unb64, world, activeFactors,
         publicFactor, finishSession, validateOrigin } from './store.mjs';
import {ensureAgentTables, evaluateDelegation, requestAgentGrant, redeemAgentGrant, manageAgentGrants,
        verifyLoopHolonomy, verifyBorromeanDelegation} from './delegation.mjs';

const path = dirname(fileURLToPath(import.meta.url));
const assets = join(path, '..', 'web');
function httpError(code, message) { const e = new Error(message); e.status = code; return e; }
function reply(res, code, object) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify(object));
}
function validBytes(x, bytes) {
  return typeof x === 'string' && /^[A-Za-z0-9_-]+$/.test(x) &&
    unb64(x).length === bytes && b64(unb64(x)) === x;
}
async function bodyJson(req) {
  if (req.headers['content-type']?.split(';')[0] !== 'application/json')
    throw httpError(415, 'Expected application/json');
  let text = '';
  for await (const part of req) {
    text += part;
    if (text.length > 80_000) throw httpError(413, 'Request too large');
  }
  try { return JSON.parse(text); }
  catch { throw httpError(400, 'Invalid JSON'); }
}
function inviteRow(db, token) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw httpError(404, 'Unknown invite');
  const row = db.prepare('SELECT * FROM invites WHERE token_hash=?').get(digest(token));
  if (!row) throw httpError(404, 'Unknown invite');
  if (row.claimed !== null) throw httpError(410, 'Invite already claimed');
  if (now() >= row.expires) throw httpError(410, 'Invite expired');
  return row;
}
function sessionRow(db, id, fresh = true) {
  if (!/^[A-Za-z0-9_-]{32}$/.test(id)) throw httpError(404, 'Unknown session');
  const row = db.prepare('SELECT * FROM sessions WHERE id=?').get(id);
  if (!row) throw httpError(404, 'Unknown session');
  if (fresh && (row.status !== 'pending' || now() >= row.expires))
    throw httpError(410, row.status === 'pending' ? 'Session expired' : 'Session closed');
  return row;
}
function accessSession(db, id) {
  const s = sessionRow(db, id, false);
  const w = world(db);
  const proofs = db.prepare('SELECT checkpoint_id FROM proofs WHERE session_id=? ORDER BY checkpoint_id').all(id).map(p=>p.checkpoint_id);
  return {
    id, status: s.status === 'pending' && now() >= s.expires ? 'expired' : s.status,
    effect: JSON.parse(s.effect), effect_sha256: s.effect_hash, audience: s.audience,
    expires: s.expires, policy: JSON.parse(s.policy),
    checkpoints: activeFactors(db, w).filter(x => JSON.parse(s.eligible).includes(x.id)).map(publicFactor), proofs,
    world: w.id,
    receipt_sha256: s.receipt ? digest(s.receipt) : null,
    delivery: s.receipt ? latestDelivery(db,id) : null,
    receipt: s.receipt ? JSON.parse(s.receipt) : null
  };
}
function challengeRow(db, invite, kind) {
  const ch = db.prepare('SELECT * FROM challenges WHERE token_hash=?').get(invite.token_hash);
  if (!ch || ch.kind !== kind || now() >= ch.expires)
    throw httpError(410, 'Challenge expired; refresh and retry');
  return ch;
}
function saveClaim(db, inv, data) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const current = db.prepare('SELECT * FROM invites WHERE token_hash=?').get(inv.token_hash);
    if (!current || current.claimed !== null || now() >= current.expires)
      throw httpError(410, 'Invite already used');
    const id = random(18);
    db.prepare(`INSERT INTO checkpoints (id,world_id,kind,label,status,credential_id,
       public_key,counter,salt,transports,device_type,backed_up,created)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(id, inv.world_id, data.kind || inv.kind, inv.label, 'pending',
           data.credential_id || null, data.public_key, data.counter || 0,
           data.salt || null, JSON.stringify(data.transports || []),
           data.device_type || null, data.backed_up ? 1 : 0, now());
    db.prepare('UPDATE invites SET claimed=? WHERE token_hash=?').run(now(), inv.token_hash);
    db.prepare('DELETE FROM challenges WHERE token_hash=?').run(inv.token_hash);
    db.exec('COMMIT');
    return { checkpoint_id: id, status: 'pending_owner_approval',
      message: 'Checkpoint recorded. The worker owner must run: pricklypair approve ' + id };
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
function proofInsert(db, s, factorID) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const current = db.prepare('SELECT status,expires FROM sessions WHERE id=?').get(s.id);
    if (!current || current.status !== 'pending' || now() >= current.expires)
      throw httpError(410, 'Session already closed or expired');
    const result = db.prepare('INSERT OR IGNORE INTO proofs (session_id,checkpoint_id,created) VALUES (?,?,?)')
      .run(s.id, factorID, now());
    if (result.changes !== 1) throw httpError(409, 'This checkpoint already approved');
    const complete = finishSession(db, s);
    db.exec('COMMIT');
    return complete ? { status: 'authorized', receipt: complete }
      : { status: 'pending_more_factors', checkpoint_id: factorID };
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
async function api(db, req, url, res) {
  const w = world(db);
  const origin = validateOrigin(w.origin);
  const pathname = url.pathname;
  if (pathname === '/api/health' && req.method === 'GET')
    return reply(res, 200, { status: 'ok', name: 'pricklypair',
      scope: 'self-hosted worker', world: w.id, origin: w.origin,
      online_signer: false, webauthn_enrollment: true, agent_delegation: true,
      borromean_quorum: true, zkqx: 'zkqx/1/bound' });
  const transfer = /^\/api\/zkqx\/([A-Za-z0-9_-]{32})$/.exec(pathname);
  if (transfer) {
    if (req.method === 'GET') return reply(res,200,readFrame(db,transfer[1]));
    if (req.method === 'POST') return reply(res,200,await acknowledge(db,transfer[1],await bodyJson(req)));
    throw httpError(405, 'Use GET or POST');
  }
  if (pathname === '/api/agent/activate' && req.method === 'POST') {
    const input = await bodyJson(req);
    try { return reply(res, 200, activateAgent(db, input.session_id, input.signature)); }
    catch (e) { throw httpError(403, e.message); }
  }
  if (pathname === '/api/agent/action' && req.method === 'POST') {
    const input = await bodyJson(req);
    try { return reply(res, 200, {status:'authorized',receipt:useAgentGrant(db,input.request,input.signature)}); }
    catch (e) { throw httpError(403, e.message); }
  }
  if (pathname === '/api/agents/request' && req.method === 'POST')
    return reply(res, 200, await requestAgentGrant(db, await bodyJson(req)));
  if (pathname === '/api/agents/redeem' && req.method === 'POST')
    return reply(res, 200, redeemAgentGrant(db, await bodyJson(req)));
  if (pathname === '/api/agents/invoke' && req.method === 'POST') {
    const input = await bodyJson(req);
    let quorumCheck = null;
    if (input.borromean_binding) {
      quorumCheck = verifyBorromeanDelegation(input.borromean_binding, {
        triad: input.triad ?? null,
        loop_edges: input.loop_edges ?? null,
        allow_double_cover: Boolean(input.allow_double_cover),
        expected_delegation_id: input.payload?.delegation_id ?? null,
        expected_epoch: input.expected_epoch ?? null
      });
      if (!quorumCheck.ok) return reply(res, 403, quorumCheck);
    } else if (input.loop_edges) {
      quorumCheck = verifyLoopHolonomy(input.loop_edges, {
        allowDoubleCover: Boolean(input.allow_double_cover)
      });
      if (!quorumCheck.ok) return reply(res, 403, quorumCheck);
    }
    const result = evaluateDelegation(db, input.payload, input.signature);
    return reply(res, 200, quorumCheck ? { ...result, quorum_verification: quorumCheck } : result);
  }
  if (pathname === '/api/delegation/verify-quorum' && req.method === 'POST') {
    const input = await bodyJson(req);
    if (input.binding) {
      const check = verifyBorromeanDelegation(input.binding, {
        triad: input.triad ?? null,
        loop_edges: input.loop_edges ?? null,
        allow_double_cover: Boolean(input.allow_double_cover),
        expected_delegation_id: input.expected_delegation_id ?? null,
        expected_epoch: input.expected_epoch ?? null
      });
      return reply(res, check.ok ? 200 : 403, check);
    }
    if (input.loop_edges) {
      const check = verifyLoopHolonomy(input.loop_edges, {
        allowDoubleCover: Boolean(input.allow_double_cover)
      });
      return reply(res, check.ok ? 200 : 403, check);
    }
    throw httpError(400, 'Expected binding or loop_edges');
  }
  if (pathname === '/api/agents/grants' && req.method === 'POST') {
    try { return reply(res, 200, manageAgentGrants(db, await bodyJson(req), 'list')); }
    catch (e) { throw httpError(403, e.message); }
  }
  if (pathname === '/api/agents/revoke' && req.method === 'POST') {
    try { return reply(res, 200, manageAgentGrants(db, await bodyJson(req), 'revoke')); }
    catch (e) { throw httpError(403, e.message); }
  }
  const matchInvite = pathname.match(/^\/api\/invites\/([A-Za-z0-9_-]{43})(?:\/([\w-]+))?$/);
  if (matchInvite) {
    const inv = inviteRow(db, matchInvite[1]);
    const action = matchInvite[2] || '';
    if (req.method === 'GET' && !action) return reply(res, 200,
      { kind: inv.kind, label: inv.label, world: w.id, expires: inv.expires,
        message: 'One-use enrollment invitation; activation requires owner approval.' });
    if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
    if (action === 'options' && ['fido', 'passkey', 'any'].includes(inv.kind)) {
      const requested = await bodyJson(req);
      const selectedKind = inv.kind === 'any' ? requested.kind : inv.kind;
      if (!['fido', 'passkey'].includes(selectedKind))
        throw httpError(400, 'Choose FIDO or phone passkey');
      const options = await generateRegistrationOptions({
        rpName: 'pricklypair · ' + w.name, rpID: origin.hostname, userName: 'checkpoint-' + inv.label,
        userID: unb64(random(16)), timeout: 90_000, attestationType: 'none',
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        preferredAuthenticatorType: selectedKind === 'fido' ? 'securityKey' : 'localDevice'
      });
      db.prepare('INSERT INTO challenges(token_hash,kind,challenge,expires) VALUES(?,?,?,?) ON CONFLICT(token_hash) DO UPDATE SET kind=excluded.kind, challenge=excluded.challenge, expires=excluded.expires')
        .run(inv.token_hash, selectedKind, options.challenge, now() + 150);
      return reply(res, 200, options);
    }
    if (action === 'complete' && ['fido', 'passkey', 'any'].includes(inv.kind)) {
      const input = await bodyJson(req);
      const kindRow = db.prepare('SELECT kind FROM challenges WHERE token_hash=?').get(inv.token_hash);
      if (!kindRow || !['fido', 'passkey'].includes(kindRow.kind))
        throw httpError(410, 'WebAuthn challenge unavailable');
      const challenge = challengeRow(db, inv, kindRow.kind);
      const result = await verifyRegistrationResponse({
        response: input, expectedChallenge: challenge.challenge,
        expectedOrigin: w.origin, expectedRPID: origin.hostname,
        requireUserPresence: true, requireUserVerification: true
      });
      if (!result.verified) throw httpError(403, 'WebAuthn registration rejected');
      const info = result.registrationInfo;
      if (!info || !info.userVerified) throw httpError(403, 'User verification is required');
      return reply(res, 200, saveClaim(db, inv, {
        kind: kindRow.kind, credential_id: info.credential.id,
        public_key: b64(info.credential.publicKey), counter: info.credential.counter,
        transports: info.credential.transports || [],
        device_type: info.credentialDeviceType, backed_up: info.credentialBackedUp
      }));
    }
    if (action === 'dice-options' && ['dice', 'any'].includes(inv.kind)) {
      const challenge = random(32), salt = random(16);
      db.prepare('INSERT INTO challenges(token_hash,kind,challenge,expires) VALUES(?,?,?,?) ON CONFLICT(token_hash) DO UPDATE SET kind=excluded.kind, challenge=excluded.challenge, expires=excluded.expires')
        .run(inv.token_hash, 'dice', challenge, now() + 150);
      return reply(res, 200, { challenge, salt, min_rolls: 50, world: w.id,
        note: 'Dice secret stays in this browser; verify public key and signature only.' });
    }
    if (action === 'dice-complete' && ['dice', 'any'].includes(inv.kind)) {
      const input = await bodyJson(req);
      const challenge = challengeRow(db, inv, 'dice');
      if (!validBytes(input.salt,16) || !validBytes(input.public_key,32) ||
          !validBytes(input.signature,64)) throw httpError(400, 'Invalid dice proof encoding');
      if (!await verifyEd25519(unb64(input.signature), unb64(challenge.challenge),
                                  unb64(input.public_key)))
        throw httpError(403, 'Invalid dice possession proof');
      return reply(res, 200, saveClaim(db, inv, {
        kind: 'dice', public_key: input.public_key, salt: input.salt, device_type: 'user-supplied-dice'
      }));
    }
    throw httpError(404, 'No such invite operation');
  }

  const matchSession = pathname.match(/^\/api\/sessions\/([A-Za-z0-9_-]{32})(?:\/(\w[\w-]*))?$/);
  if (matchSession) {
    const id = matchSession[1], action = matchSession[2] || '';
    if (req.method === 'GET' && !action) return reply(res, 200, accessSession(db, id));
    if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
    const s = sessionRow(db, id);
    if (action === 'webauthn-options') {
      const eligible = new Set(JSON.parse(s.eligible));
      const active = activeFactors(db, w).filter(x => eligible.has(x.id) && (x.kind === 'fido' || x.kind === 'passkey'));
      const options = await generateAuthenticationOptions({
        rpID: origin.hostname, challenge: unb64(s.challenge), timeout: 90_000,
        allowCredentials: active.map(x => ({
          id: x.credential_id, transports: JSON.parse(x.transports || '[]')
        })), userVerification: 'required'
      });
      return reply(res, 200, options);
    }
    if (action === 'webauthn-complete') {
      const input = await bodyJson(req);
      const credential = db.prepare("SELECT * FROM checkpoints WHERE world_id=? AND credential_id=? AND status='active'")
        .get(w.id, input.id);
      if (!credential || !JSON.parse(s.eligible).includes(credential.id) || !['fido','passkey'].includes(credential.kind))
        throw httpError(403, 'Unknown or inactive physical credential');
      const verified = await verifyAuthenticationResponse({
        response: input, expectedChallenge: s.challenge, expectedOrigin: w.origin,
        expectedRPID: origin.hostname, requireUserVerification: true,
        credential: { id: credential.credential_id, publicKey: unb64(credential.public_key),
          counter: credential.counter, transports: JSON.parse(credential.transports || '[]') }
      });
      if (!verified.verified || !verified.authenticationInfo.userVerified)
        throw httpError(403, 'Authenticator assertion rejected');
      // Counter is owned by the credential, rather than by the session.
      db.prepare('UPDATE checkpoints SET counter=? WHERE id=?').run(
        verified.authenticationInfo.newCounter, credential.id);
      return reply(res, 200, proofInsert(db, s, credential.id));
    }
    if (action === 'dice-options') {
      const eligible = new Set(JSON.parse(s.eligible));
      const active = activeFactors(db, w).filter(x => eligible.has(x.id) && x.kind === 'dice');
      return reply(res, 200, { challenge: s.challenge,
        factors: active.map(x => ({ id: x.id, label: x.label, salt: x.salt })),
        effect_sha256: s.effect_hash, audience: s.audience, expires: s.expires });
    }
    if (action === 'dice-complete') {
      const input = await bodyJson(req);
      const factor = db.prepare("SELECT * FROM checkpoints WHERE id=? AND world_id=? AND kind='dice' AND status='active'")
        .get(input.checkpoint_id, w.id);
      if (!factor || !JSON.parse(s.eligible).includes(factor.id) || !validBytes(input.signature,64))
        throw httpError(403, 'Unknown or ineligible dice factor or bad proof');
      if (!await verifyEd25519(unb64(input.signature), unb64(s.challenge), unb64(factor.public_key)))
        throw httpError(403, 'Invalid dice signature');
      return reply(res, 200, proofInsert(db, s, factor.id));
    }
    throw httpError(404, 'No such session operation');
  }
  throw httpError(404, 'Unknown API path');
}
function asset(res, filename, contentType) {
  const data = readFileSync(join(assets, filename));
  res.writeHead(200, { 'Content-Type': contentType,
    'Cache-Control': filename.endsWith('.js') ? 'public, max-age=300' : 'no-store',
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    'Cross-Origin-Resource-Policy': 'same-origin' });
  res.end(data);
}
export function createWorker({ db = openStore(), host = '127.0.0.1', port = 8787 } = {}) {
  ensureAgentTables(db);
  initDelivery(db);
  const server = http.createServer(async (req, res) => {
    try {
      const w = world(db), expected = validateOrigin(w.origin);
      if (req.headers.host !== expected.host)
        throw httpError(421, 'Wrong Host; configure the worker public origin');
      if (req.headers.origin && req.headers.origin !== w.origin)
        throw httpError(403, 'Request origin mismatch');
      const url = new URL(req.url || '/', w.origin);
      const path = url.pathname;
      if (path.startsWith('/api/')) return await api(db, req, url, res);
      if (req.method !== 'GET' && req.method !== 'HEAD') throw httpError(405, 'Method not allowed');
      if (path === '/mark.svg' || path === '/favicon.ico')
        return asset(res, '../assets/mark.svg', 'image/svg+xml');
      if (path === '/app.js') return asset(res, 'app.js', 'application/javascript; charset=utf-8');
      if (path === '/style.css') return asset(res, 'style.css', 'text/css; charset=utf-8');
      if (path === '/' || /^\/i\/[A-Za-z0-9_-]{43}$/.test(path) ||
          /^\/s\/[A-Za-z0-9_-]{32}$/.test(path))
        return asset(res, 'index.html', 'text/html; charset=utf-8');
      throw httpError(404, 'No such page');
    } catch (e) {
      const status = e.status || (e.message?.startsWith('UNIQUE constraint') ? 409 : 400);
      reply(res, status, { error: String(e.message || e) });
    }
  });
  const reap = setInterval(() => {
    try { expire(db); } catch (err) { console.error('Delivery journal cleanup:',err.code); }
  },60000).unref();
  server.once('close', () => clearInterval(reap));
  server.listen(port, host);
  return server;
}
