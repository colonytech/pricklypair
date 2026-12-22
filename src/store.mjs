import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, chmodSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { randomBytes, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';

export const home = process.env.PRICKLYPAIR_HOME || join(homedir(), '.local', 'share', 'pricklypair');
export const now = () => Math.floor(Date.now() / 1000);
export const b64 = x => Buffer.from(x).toString('base64url');
export const unb64 = x => Buffer.from(x, 'base64url');
export const random = (n = 32) => b64(randomBytes(n));
export const digest = x => createHash('sha256').update(x).digest('hex');
export const canonical = x => JSON.stringify(sortDeep(x));
const sortDeep = x => Array.isArray(x) ? x.map(sortDeep) : x && typeof x === 'object'
  ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([k, v]) => [k, sortDeep(v)]))
  : x;

export function openStore(folder = home) {
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  try { chmodSync(folder, 0o700); } catch {}
  const filename = join(folder, 'worker.sqlite');
  const db = new DatabaseSync(filename, { timeout: 5000 });
  db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000');
  db.exec(`
    CREATE TABLE IF NOT EXISTS worlds(
      id TEXT PRIMARY KEY, name TEXT NOT NULL, origin TEXT NOT NULL,
      policy TEXT NOT NULL, created INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS invites(
      token_hash TEXT PRIMARY KEY, world_id TEXT NOT NULL REFERENCES worlds(id),
      kind TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL,
      expires INTEGER NOT NULL, claimed INTEGER DEFAULT NULL
    );
    CREATE TABLE IF NOT EXISTS challenges(
      token_hash TEXT PRIMARY KEY REFERENCES invites(token_hash),
      kind TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS checkpoints(
      id TEXT PRIMARY KEY, world_id TEXT NOT NULL REFERENCES worlds(id),
      kind TEXT NOT NULL, label TEXT NOT NULL, status TEXT NOT NULL,
      credential_id TEXT, public_key TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0,
      salt TEXT, transports TEXT, device_type TEXT, backed_up INTEGER,
      created INTEGER NOT NULL, approved INTEGER,
      UNIQUE(world_id, credential_id)
    );
    CREATE TABLE IF NOT EXISTS sessions(
      id TEXT PRIMARY KEY, world_id TEXT NOT NULL REFERENCES worlds(id),
      effect TEXT NOT NULL, effect_hash TEXT NOT NULL, audience TEXT NOT NULL,
      challenge TEXT NOT NULL, policy TEXT NOT NULL,
      eligible TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL,
      expires INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
      consumed INTEGER, receipt TEXT
    );
    CREATE TABLE IF NOT EXISTS proofs(
      session_id TEXT NOT NULL REFERENCES sessions(id),
      checkpoint_id TEXT NOT NULL REFERENCES checkpoints(id),
      created INTEGER NOT NULL, PRIMARY KEY(session_id, checkpoint_id)
    );
    CREATE TABLE IF NOT EXISTS grants(
      id TEXT PRIMARY KEY, world_id TEXT NOT NULL REFERENCES worlds(id),
      session_id TEXT NOT NULL UNIQUE REFERENCES sessions(id),
      agent_spki TEXT NOT NULL, rule TEXT NOT NULL,
      created INTEGER NOT NULL, expires INTEGER NOT NULL,
      max_uses INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0,
      revoked INTEGER
    );
    CREATE TABLE IF NOT EXISTS grant_events(
      grant_id TEXT NOT NULL REFERENCES grants(id),
      request_id TEXT NOT NULL, request_hash TEXT NOT NULL,
      receipt TEXT NOT NULL, PRIMARY KEY(grant_id,request_id)
    );
  `);
  if (!db.prepare("PRAGMA table_info(sessions)").all().some(x => x.name === 'eligible'))
    db.exec("ALTER TABLE sessions ADD COLUMN eligible TEXT NOT NULL DEFAULT '[]'");
  if (existsSync(filename)) chmodSync(filename, 0o600);
  return db;
}
export function world(db) {
  const row = db.prepare('SELECT * FROM worlds ORDER BY created LIMIT 1').get();
  if (!row) throw new Error('Run: pricklypair init');
  return row;
}
export function initWorld(db, name = 'my pricklypair', origin = 'http://localhost:8787') {
  const prior = db.prepare('SELECT * FROM worlds LIMIT 1').get();
  if (prior) throw new Error('Already initialized. Existing world: ' + prior.id);
  origin = validateOrigin(origin).origin;
  const row = { id: random(16), name, origin,
    policy: JSON.stringify({ at_least: { k: 1, of: 'active' } }), created: now() };
  db.prepare('INSERT INTO worlds VALUES (:id,:name,:origin,:policy,:created)').run(row);
  return row;
}
export function validateOrigin(origin) {
  const u = new URL(origin);
  if (u.username || u.password || u.pathname !== '/' || u.search || u.hash ||
      !(u.protocol === 'https:' || (u.protocol === 'http:' &&
        (u.hostname === 'localhost' || u.hostname === '127.0.0.1')))) {
    throw new Error('WebAuthn requires an HTTPS origin or local http://localhost. Provide origin without a path.');
  }
  return u;
}
export function invite(db, { kind, label = 'checkpoint', ttl = 900 }) {
  if (!['any', 'fido', 'passkey', 'dice'].includes(kind)) throw new Error('Kind: any | fido | passkey | dice');
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > 86_400) throw new Error('TTL must be 60..86400 seconds');
  if (label.length < 1 || label.length > 80) throw new Error('Label must have 1..80 characters');
  const w = world(db);
  const token = random(32);
  db.prepare('INSERT INTO invites (token_hash,world_id,kind,label,created,expires) VALUES (?,?,?,?,?,?)')
    .run(digest(token), w.id, kind, label, now(), now() + ttl);
  return { url: w.origin + '/i/' + token, ttl, kind, label };
}
export function createSession(db, effect, audience = 'pricklypair-demo', ttl = 300) {
  const w = world(db);
  if (!effect || typeof effect !== 'object' || Array.isArray(effect)) throw new Error('Effect must be a JSON object');
  if (canonical(effect).length > 16_384) throw new Error('Effect exceeds 16 KiB');
  if (!Number.isInteger(ttl) || ttl < 30 || ttl > 3600) throw new Error('TTL must be 30..3600 seconds');
  if (typeof audience !== 'string' || !audience || audience.length > 150) throw new Error('Audience must be 1..150 characters');
  const sid = random(24);
  const created = now();
  const entry = {
    id: sid, world_id: w.id, effect: canonical(effect), effect_hash: digest(canonical(effect)),
    audience, challenge: random(32), policy: w.policy,
    eligible: JSON.stringify(activeFactors(db, w).map(x => x.id)),
    created, expires: created + ttl, status: 'pending'
  };
  db.prepare(`INSERT INTO sessions
    (id,world_id,effect,effect_hash,audience,challenge,policy,eligible,created,expires,status)
    VALUES (:id,:world_id,:effect,:effect_hash,:audience,:challenge,:policy,:eligible,:created,:expires,:status)`).run(entry);
  return { url: w.origin + '/s/' + sid, id: sid, expires: entry.expires, effect_sha256: entry.effect_hash };
}
export function publicFactor(row) {
  return { id: row.id, kind: row.kind, label: row.label, status: row.status, created: row.created,
    device_type: row.device_type || null, backed_up: !!row.backed_up };
}
export function activeFactors(db, w) {
  return db.prepare("SELECT * FROM checkpoints WHERE world_id=? AND status='active' ORDER BY created, id").all(w.id);
}
export function evalPolicy(policy, satisfied, active) {
  const registered = new Set(active.map(x => x.id));
  const seen = new Set([...satisfied].filter(x => registered.has(x)));
  function witnesses(node, depth = 0) {
    if (depth > 12) throw Error('Policy depth exceeded');
    if (typeof node !== 'object' || Array.isArray(node) || !node || Object.keys(node).length !== 1)
      throw Error('Malformed policy');
    if ('factor' in node) return seen.has(node.factor) ? [new Set([node.factor])] : [];
    if ('all' in node || 'any' in node) {
      const isAll = 'all' in node;
      const rules = node.all ?? node.any;
      if (!Array.isArray(rules) || rules.length < 1 || rules.length > 48) throw Error('Invalid policy branch');
      if (!isAll) return rules.flatMap(x => witnesses(x, depth + 1)).slice(0, 4096);
      let states = [new Set()];
      for (const r of rules) {
        const choices = witnesses(r, depth + 1);
        states = states.flatMap(s => choices.map(t => new Set([...s, ...t])));
        if (states.length > 4096) throw Error('Policy complexity bound');
      }
      return states;
    }
    if ('at_least' in node) {
      const { k, of: choices } = node.at_least;
      const rules = choices === 'active' ? active.map(x => ({ factor: x.id })) : choices;
      if (!Array.isArray(rules) || rules.length < 1 || rules.length > 48 ||
          !Number.isInteger(k) || k < 1 || k > rules.length) throw Error('Invalid threshold');
      let states = [{ count: 0, ids: new Set() }];
      for (const r of rules) {
        const witnessOptions = witnesses(r, depth + 1);
        const next = states.slice();
        for (const s of states) {
          if (s.count >= k) continue;
          for (const witness of witnessOptions) {
            if ([...witness].some(id => s.ids.has(id))) continue;
            next.push({ count: s.count + 1, ids: new Set([...s.ids, ...witness]) });
          }
        }
        if (next.length > 4096) throw Error('Threshold complexity bound');
        states = next;
      }
      return states.filter(s => s.count >= k).map(s => s.ids);
    }
    throw Error('Unknown policy operator');
  }
  return witnesses(policy).length > 0;
}
export function finishSession(db, session) {
  const w = world(db);
  const ids = new Set(db.prepare('SELECT checkpoint_id FROM proofs WHERE session_id=?').all(session.id).map(x => x.checkpoint_id));
  const eligible = new Set(JSON.parse(session.eligible));
  const active = activeFactors(db, w).filter(x => eligible.has(x.id));
  const allowed = evalPolicy(JSON.parse(session.policy), ids, active);
  if (!allowed) return null;
  const approved = [...ids].sort();
  const receipt = { schema: 'pricklypair.local-authorization.v1', session: session.id,
    world: w.id, effect_sha256: session.effect_hash, audience: session.audience,
    checkpoint_ids: approved, policy_sha256: digest(session.policy),
    accepted_at: now(), note: 'local worker receipt, not a portable cryptographic signature' };
  db.prepare("UPDATE sessions SET status='authorized', consumed=?, receipt=? WHERE id=? AND status='pending'")
    .run(now(), canonical(receipt), session.id);
  return receipt;
}
