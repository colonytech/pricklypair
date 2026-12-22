// Post-authorization delivery journal. Only a committed receipt digest is exchanged.
// Keep the verifier and the receiver on separate machines in actual deployments.
import { b64, unb64, digest, now, random, validateOrigin, world } from './store.mjs';

export function initDelivery(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS zkqx_out(
      id TEXT PRIMARY KEY, session TEXT REFERENCES sessions(id),
      grant_id TEXT, request_id TEXT, receipt_sha256 TEXT NOT NULL,
      receiver TEXT UNIQUE NOT NULL, sender TEXT NOT NULL, wire BLOB, pending BLOB,
      expires INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'unconfirmed',
      acknowledged INTEGER, proof_hash TEXT,
      FOREIGN KEY(grant_id,request_id) REFERENCES grant_events(grant_id,request_id)
    );
    CREATE INDEX IF NOT EXISTS zkqx_session ON zkqx_out(session);
    CREATE INDEX IF NOT EXISTS zkqx_expiry ON zkqx_out(expires) WHERE state='unconfirmed';
    CREATE TABLE IF NOT EXISTS zkqx_in(
      receiver TEXT PRIMARY KEY, public_key BLOB NOT NULL, secret BLOB,
      deadline INTEGER NOT NULL, transfer TEXT, receipt_sha256 TEXT, proof BLOB
    );
  `);
  expire(db);
}

export function expire(db) {
  const t = now();
  db.prepare("UPDATE zkqx_out SET state='expired',pending=NULL,wire=NULL WHERE state='unconfirmed' AND expires<=?").run(t);
  db.prepare('DELETE FROM zkqx_in WHERE deadline<=?').run(t);
}

function fail(message, status = 400) { throw Object.assign(Error(message), { status }); }
function decode(value, length) {
  if (typeof value !== 'string' || value.length !== Math.ceil(4 * length / 3)) fail('Invalid zkqx field');
  const data = unb64(value);
  if (data.length !== length || b64(data) !== value) fail('Invalid zkqx encoding');
  return data;
}
function state(row) {
  return row.state === 'unconfirmed' && row.expires <= now() ? 'expired' : row.state;
}
export function latestDelivery(db, session) {
  const row = db.prepare('SELECT state,expires FROM zkqx_out WHERE session=? ORDER BY rowid DESC LIMIT 1').get(session);
  return row ? state(row) : 'unsent';
}
function outgoing(db,id) {
  const row = db.prepare('SELECT * FROM zkqx_out WHERE id=?').get(id);
  if (!row) fail('Unknown zkqx delivery',404);
  return row;
}

function summary(db,id) {
  const row = outgoing(db,id);
  const result = { id, status:state(row), receipt_sha256:row.receipt_sha256, expires:row.expires };
  if (result.status === 'unconfirmed') {
    result.pickup = validateOrigin(world(db).origin).origin + '/api/zkqx/' + id + '#' + row.sender + '.' + row.receiver;
  }
  if (row.acknowledged) result.confirmed_at = row.acknowledged;
  return result;
}

async function prepare(db) {
  const { setup } = await import('./zkqx.mjs');
  const { publicKey,secretKey } = await setup('receive');
  try {
    db.prepare('INSERT INTO zkqx_in(receiver,public_key,secret,deadline) VALUES(?,?,?,?)')
      .run(digest(publicKey), publicKey, secretKey, now()+86400);
    return b64(publicKey);
  } finally { secretKey.fill(0); }
}

async function send(db, session, flags) {
  const { grant, request, to } = flags;
  const ttl = Number(flags.ttl ?? 900);
  if (!Number.isSafeInteger(ttl) || ttl < 60 || ttl > 3600) fail('Use --ttl 60..3600 seconds');
  if (!to) fail('Specify --to with a fresh recipient setup');
  const peer = decode(to,64);
  const receiver = digest(peer);
  if (db.prepare('SELECT 1 FROM zkqx_in WHERE receiver=?').get(receiver))
    fail('Prepare the receiver setup in a separate recipient home');
  const w = world(db);
  let decision;
  if (session && !grant && !request) {
    decision = db.prepare("SELECT receipt FROM sessions WHERE id=? AND world_id=? AND status='authorized'").get(session,w.id);
  } else if (!session && typeof grant === 'string' && typeof request === 'string') {
    decision = db.prepare(`SELECT e.receipt FROM grant_events e JOIN grants g ON g.id=e.grant_id
      WHERE e.grant_id=? AND e.request_id=? AND g.world_id=?`).get(grant,request,w.id);
  } else fail('Specify one session ID or --grant ID --request ID');
  if (!decision?.receipt) fail('A committed authorized receipt is required');
  const sha = digest(decision.receipt);
  const { setup,seal } = await import('./zkqx.mjs');
  const sender = await setup('send');
  const { wire,pending } = await seal(sender,peer,Buffer.from(sha,'hex'));
  const id = random(24);
  const wrote = db.prepare(`INSERT INTO zkqx_out
    (id,session,grant_id,request_id,receipt_sha256,receiver,sender,wire,pending,expires)
    VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(receiver) DO NOTHING`)
    .run(id,session??null,grant??null,request??null,sha,receiver,b64(sender.publicKey),wire,pending,now()+ttl);
  if (wrote.changes !== 1) fail('Receiver setup already used. Prepare a fresh setup.');
  return summary(db,id);
}

// These are the only two public operations. A pickup does not disclose the
// local receipt, its digest, the session, or the verification statement.
export function readFrame(db,id) {
  const row = outgoing(db,id);
  if (state(row) !== 'unconfirmed') fail('Delivery closed',410);
  return {wire:b64(row.wire)};
}
export async function acknowledge(db,id,input) {
  const proof = decode(input?.proof,96);
  const row = outgoing(db,id);
  const hash = digest(proof);
  // Identical acknowledgement after a lost HTTP response has no side effects.
  if (row.state === 'confirmed' && row.proof_hash === hash) return {status:'confirmed'};
  if (state(row) !== 'unconfirmed') fail('Delivery closed',410);
  const { verify } = await import('./zkqx.mjs');
  let valid = false;
  try { valid = await verify(Buffer.from(row.pending), proof); } catch {}
  if (valid !== true) fail('Receipt verification failed',403);
  const t = now();
  const changed = db.prepare(`UPDATE zkqx_out SET state='confirmed',acknowledged=?,proof_hash=?,wire=NULL,pending=NULL
    WHERE id=? AND state='unconfirmed' AND expires>?`).run(t,hash,id,t);
  if (!changed.changes && outgoing(db,id).proof_hash !== hash) fail('Delivery closed',410);
  return {status:'confirmed'};
}

async function exchange(endpoint, proof) {
  const res = await fetch(endpoint, {
    method:proof ? 'POST' : 'GET', signal:AbortSignal.timeout(15000), redirect:'error', cache:'no-store',
    headers:proof ? {'Content-Type':'application/json'} : {},
    body:proof ? JSON.stringify({proof:b64(proof)}) : undefined
  });
  if (!res.ok) { await res.body?.cancel(); fail('Worker returned HTTP '+res.status); }
  const chunks = [];
  let size=0;
  for await (const part of res.body) {
    if ((size+=part.length)>1024) fail('Oversized zkqx reply');
    chunks.push(part);
  }
  return JSON.parse(Buffer.concat(chunks).toString());
}

async function receive(db,pickup,expected) {
  const link = new URL(pickup);
  const fields = /^#([\w-]{43})\.([0-9a-f]{64})$/.exec(link.hash);
  if (!fields || link.username || link.password || link.search || !/^\/api\/zkqx\/[\w-]{32}$/.test(link.pathname))
    fail('Use the complete pickup URL from the operator');
  if (expected !== undefined && !/^[0-9a-f]{64}$/.test(expected)) fail('Expected a lowercase receipt SHA-256');
  const endpoint = validateOrigin(link.origin).origin + link.pathname;
  const sender = decode(fields[1],32), receiver = fields[2], transfer = digest(link.href);
  let row = db.prepare('SELECT transfer,receipt_sha256,proof FROM zkqx_in WHERE receiver=?').get(receiver);
  if (!row || (row.transfer && row.transfer !== transfer)) fail('Unknown, expired or consumed receiver setup');
  if (!row.transfer) {
    const wire = decode((await exchange(endpoint)).wire,48);
    const { open } = await import('./zkqx.mjs');
    // Claim once, including across concurrent processes. An interrupted open
    // consumes this setup. A lost reply can only retransmit the saved proof.
    const claimed = db.prepare(`DELETE FROM zkqx_in WHERE receiver=? AND transfer IS NULL AND deadline>?
      RETURNING public_key,secret,deadline`).get(receiver,now());
    if (!claimed) fail('Receiver setup already claimed');
    const secretKey = Buffer.from(claimed.secret);
    claimed.secret.fill(0);
    const {message,proof} = await open({publicKey:Buffer.from(claimed.public_key),secretKey},sender,wire);
    if (message.length !== 32) fail('Expected a receipt digest');
    row = {receipt_sha256:message.toString('hex'),proof};
    if (expected && expected !== row.receipt_sha256) fail('Receipt digest mismatch. Use a fresh setup.');
    if (claimed.deadline <= now()) fail('Receiver setup expired');
    db.prepare(`INSERT INTO zkqx_in(receiver,public_key,deadline,transfer,receipt_sha256,proof)
      VALUES(?,?,?,?,?,?)`).run(receiver,claimed.public_key,claimed.deadline,transfer,row.receipt_sha256,proof);
  }
  if (!row.receipt_sha256) fail('Interrupted exchange. Use a fresh setup.');
  if (expected && expected !== row.receipt_sha256) fail('Receipt digest mismatch');
  if (row.proof) {
    try {
      const reply = await exchange(endpoint,row.proof);
      if (reply.status !== 'confirmed') fail('Unexpected response');
    } catch (error) {
      fail('Digest saved. Acknowledgement unconfirmed. Retry this pickup before expiry. '+error.message);
    }
    db.prepare('UPDATE zkqx_in SET proof=NULL WHERE receiver=?').run(receiver);
  }
  return {status:'confirmed',receipt_sha256:row.receipt_sha256};
}

export async function deliveryCommand(db,args,flags) {
  initDelivery(db);
  const [verb,id] = args;
  const options = {prepare:[],send:['grant','request','to','ttl'],receive:['expect'],status:[],cancel:[]};
  if (!Object.hasOwn(options,verb) || args.length>2 || Object.keys(flags).some(k=>!options[verb].includes(k)))
    fail('Usage: pricklypair zkqx prepare | send | receive | status | cancel');
  if (verb==='prepare' && !id) return prepare(db);
  if (verb==='send') return send(db,id,flags);
  if (!id || verb==='prepare') fail('Check zkqx arguments with pricklypair --help');
  if (verb==='receive') return receive(db,id,flags.expect);
  if (verb==='cancel') {
    const changed = db.prepare("UPDATE zkqx_out SET state='cancelled',wire=NULL,pending=NULL WHERE id=? AND state='unconfirmed' AND expires>?").run(id,now());
    if (!changed.changes) fail('Delivery closed or unknown');
  }
  return summary(db,id);
}
