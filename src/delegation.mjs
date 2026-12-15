import { createPublicKey, createPrivateKey, sign, verify, generateKeyPairSync, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { now, random, unb64, b64, canonical, world } from './store.mjs';
import { DAAT20_DEFAULT_K0, DAAT20_DEFAULT_K1, sealDaat20, verifyDaat20,
         deriveBorromeanVector32, evaluateBorromeanTriad } from './vault.mjs';

const context='pricklypair.agent.proof.v1';
function requireKey(data, type) {
  if (typeof data!=='string' || !/^[A-Za-z0-9_-]+$/.test(data) || data.length>256)
    throw Error('Invalid agent key');
  const key=createPublicKey({key:unb64(data),format:'der',type:'spki'});
  if (key.asymmetricKeyType!==type) throw Error('Wrong agent key type');
  return key;
}
export function keygen(prefix) {
  const signing=generateKeyPairSync('ed25519');
  const encryption=generateKeyPairSync('x25519');
  mkdirSync(dirname(prefix),{recursive:true,mode:0o700});
  const files=[
    [prefix+'.signing.pem',signing.privateKey.export({type:'pkcs8',format:'pem'})],
    [prefix+'.encryption.pem',encryption.privateKey.export({type:'pkcs8',format:'pem'})]
  ];
  for(const [name,content] of files) writeFileSync(name,content,{mode:0o600,flag:'wx'});
  return {
    signing_public_key:b64(signing.publicKey.export({type:'spki',format:'der'})),
    encryption_public_key:b64(encryption.publicKey.export({type:'spki',format:'der'})),
    signing_private_file:prefix+'.signing.pem',encryption_private_file:prefix+'.encryption.pem'
  };
}
export function signAction(privateFile,payload) {
  const key=createPrivateKey(readFileSync(privateFile));
  if (key.asymmetricKeyType!=='ed25519') throw Error('Expected Ed25519 signing identity');
  return b64(sign(null,Buffer.from(context+'\n'+canonical(payload)),key));
}
export function verifyAction(publicKey,payload,signature) {
  if(typeof signature!=='string'|| !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
  try{return verify(null,Buffer.from(context+'\n'+canonical(payload)),
    requireKey(publicKey,'ed25519'),unb64(signature));}catch{return false;}
}
function validateScope(scope){
  if(!scope||typeof scope!=='object'||Array.isArray(scope)||
      Object.keys(scope).some(k=>!['actions','resources','max_amount_cents'].includes(k)))
    throw Error('Scope must contain explicit actions and resources');
  for(const field of ['actions','resources']){
    if(!Array.isArray(scope[field])||scope[field].length<1||scope[field].length>50||
       scope[field].some(x=>typeof x!=='string'||x.length<1||x.length>160)||
       new Set(scope[field]).size!==scope[field].length) throw Error('Invalid '+field+' scope');
  }
  if(scope.max_amount_cents!==undefined &&
     (!Number.isSafeInteger(scope.max_amount_cents)||scope.max_amount_cents<0))
    throw Error('Invalid maximum amount');
  return scope;
}
export function ensureAgentTables(db){
  db.exec(`CREATE TABLE IF NOT EXISTS delegations(
      id TEXT PRIMARY KEY,world_id TEXT NOT NULL REFERENCES worlds(id),
      public_key TEXT NOT NULL,scope TEXT NOT NULL,audience TEXT NOT NULL,
      expires INTEGER NOT NULL,max_uses INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0,
      revoked INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,
      approval_session TEXT
    );
    CREATE TABLE IF NOT EXISTS delegation_nonces(
      delegation_id TEXT NOT NULL REFERENCES delegations(id),
      nonce TEXT NOT NULL,created INTEGER NOT NULL,
      PRIMARY KEY(delegation_id,nonce)
    );
    CREATE TABLE IF NOT EXISTS agent_requests(
      id TEXT PRIMARY KEY,world_id TEXT NOT NULL REFERENCES worlds(id),
      public_key TEXT NOT NULL,scope TEXT NOT NULL,audience TEXT NOT NULL,
      expires INTEGER NOT NULL,max_uses INTEGER NOT NULL,
      request_nonce TEXT NOT NULL,session_id TEXT NOT NULL REFERENCES sessions(id),
      redeemed INTEGER NOT NULL DEFAULT 0,
      UNIQUE(world_id,public_key,request_nonce)
    );
    CREATE TABLE IF NOT EXISTS agent_management_nonces(
      public_key TEXT NOT NULL, nonce TEXT NOT NULL,
      created INTEGER NOT NULL, PRIMARY KEY(public_key,nonce)
    );`);
}
export function grant(db,{public_key,scope,audience='pricklypair',ttl=86400,max_uses=100,approval_session=null}){
  const w=world(db);
  requireKey(public_key,'ed25519');
  validateScope(scope);
  if(typeof audience!=='string'||!audience||audience.length>160)throw Error('Invalid audience');
  if(!Number.isInteger(ttl)||ttl<60||ttl>31_536_000)throw Error('TTL must be 60 seconds to 365 days');
  if(!Number.isInteger(max_uses)||max_uses<1||max_uses>1000000)throw Error('Max uses must be 1..1000000');
  const row={id:random(20),world_id:w.id,public_key,scope:canonical(scope),audience,
    expires:now()+ttl,max_uses,used:0,revoked:0,created:now(),approval_session};
  db.prepare(`INSERT INTO delegations(id,world_id,public_key,scope,audience,expires,
    max_uses,used,revoked,created,approval_session)
    VALUES(:id,:world_id,:public_key,:scope,:audience,:expires,
    :max_uses,:used,:revoked,:created,:approval_session)`).run(row);
  return {id:row.id,scope,expires:row.expires,max_uses,public_key,audience,approved_via:approval_session?'physical_checkpoint':'local_cli'};
}
export function actionPayload({delegation_id,action,resource,nonce,issued_at,amount_cents=0,audience}){
  return {delegation_id,action,resource,nonce,issued_at,amount_cents,audience};
}
export function evaluateDelegation(db,payload,signature){
  if(!payload||typeof payload!=='object'||Array.isArray(payload)||
    Object.keys(payload).sort().join(',')!==Object.keys(
      actionPayload({delegation_id:'',action:'',resource:'',nonce:'',issued_at:0,audience:''})).sort().join(','))
    throw Error('Malformed signed action');
  const row=db.prepare('SELECT * FROM delegations WHERE id=?').get(payload.delegation_id);
  if(!row||row.revoked||row.expires<=now()||row.used>=row.max_uses)
    throw Error('Delegation revoked, exhausted or expired');
  if(payload.audience!==row.audience||!Number.isSafeInteger(payload.issued_at)||
    Math.abs(now()-payload.issued_at)>90||typeof payload.nonce!=='string'||
    !/^[A-Za-z0-9_-]{32}$/.test(payload.nonce))throw Error('Invalid agent request freshness or audience');
  if(!verifyAction(row.public_key,payload,signature))throw Error('Agent proof of possession invalid');
  const scope=JSON.parse(row.scope);
  if(!scope.actions.includes(payload.action)||!scope.resources.includes(payload.resource)||
     !Number.isSafeInteger(payload.amount_cents)||payload.amount_cents<0||
     (scope.max_amount_cents!==undefined&&payload.amount_cents>scope.max_amount_cents))
    throw Error('Delegation does not cover this operation');
  db.exec('BEGIN IMMEDIATE');
  try{
    const update=db.prepare('UPDATE delegations SET used=used+1 WHERE id=? AND revoked=0 AND expires>? AND used<max_uses')
      .run(row.id,now());
    if(update.changes!==1)throw Error('Delegation changed before execution');
    db.prepare('INSERT INTO delegation_nonces(delegation_id,nonce,created) VALUES(?,?,?)')
      .run(row.id,payload.nonce,now());
    db.exec('COMMIT');
  }catch(e){db.exec('ROLLBACK');throw e;}
  return {status:'authorized',delegation_id:row.id,audience:payload.audience,
    action:payload.action,resource:payload.resource,amount_cents:payload.amount_cents,
    operation_digest:createHash('sha256').update(canonical(payload)).digest('hex'),uses_remaining:row.max_uses-row.used-1,
    note:'worker authorization receipt, not a third-party service login'};
}
export async function requestAgentGrant(db,input){
  const {public_key,scope,audience='pricklypair',ttl=86400,max_uses=100,
         nonce,issued_at,signature}=input||{};
  requireKey(public_key,'ed25519'); validateScope(scope);
  if(!Number.isInteger(ttl)||ttl<60||ttl>31_536_000||
     !Number.isInteger(max_uses)||max_uses<1||max_uses>1000000||
     typeof audience!=='string'||audience.length>160||!audience||
     !Number.isInteger(issued_at)||Math.abs(now()-issued_at)>90||
     typeof nonce!=='string'||!/^[A-Za-z0-9_-]{32}$/.test(nonce))
    throw Error('Invalid requested authority');
  const msg={public_key,scope,audience,ttl,max_uses,nonce,issued_at};
  if(!verifyAction(public_key,{kind:'request-delegation',...msg},signature))
    throw Error('Agent grant request proof failed');
  const {createSession,activeFactors}=await import('./store.mjs');
  const w=world(db);
  if(!activeFactors(db,w).length)throw Error('First enroll and activate a physical checkpoint');
  db.exec('BEGIN IMMEDIATE');
  try{
    const session=createSession(db,{kind:'delegate-agent',public_key,scope,audience,ttl,max_uses,nonce},
      audience,300);
    const id=random(18);
    db.prepare(`INSERT INTO agent_requests
      (id,world_id,public_key,scope,audience,expires,max_uses,request_nonce,session_id,redeemed)
      VALUES(?,?,?,?,?,?,?,?,?,0)`)
      .run(id,w.id,public_key,canonical(scope),audience,ttl,max_uses,nonce,session.id);
    db.exec('COMMIT');
    return {request_id:id,authorization_url:session.url,expires:session.expires,
      session_id:session.id,agent_public_key:public_key};
  }catch(e){db.exec('ROLLBACK');throw e;}
}
export function redeemAgentGrant(db,{request_id,nonce,issued_at,signature}){
  const req=db.prepare(`SELECT r.*,s.status AS session_status,s.expires AS session_expires
     FROM agent_requests r JOIN sessions s ON s.id=r.session_id WHERE r.id=?`).get(request_id);
  if(!req||req.redeemed||req.session_status!=='authorized'||req.session_expires<=now())
    throw Error('Requested delegation is not authorized or already consumed');
  const msg={kind:'redeem-delegation',request_id,session_id:req.session_id,nonce,issued_at};
  if(!Number.isInteger(issued_at)||Math.abs(now()-issued_at)>90||typeof nonce!=='string'||
     !/^[A-Za-z0-9_-]{32}$/.test(nonce)||
     !verifyAction(req.public_key,msg,signature))throw Error('Grant redemption proof rejected');
  db.exec('BEGIN IMMEDIATE');
  try{
    const updated=db.prepare('UPDATE agent_requests SET redeemed=1 WHERE id=? AND redeemed=0').run(req.id);
    if(updated.changes!==1)throw Error('Grant already redeemed');
    const output=grant(db,{public_key:req.public_key,scope:JSON.parse(req.scope),audience:req.audience,
      ttl:req.expires,max_uses:req.max_uses,approval_session:req.session_id});
    db.exec('COMMIT');
    return output;
  }catch(e){db.exec('ROLLBACK');throw e;}
}
// Management is limited to delegations physically approved for this signing key.
// Management signatures cannot authorize another agent or access another user's grants.
export function manageAgentGrants(db, input, verb) {
  if (!['list', 'revoke'].includes(verb)) throw Error('Invalid management operation');
  const {public_key,nonce,issued_at,signature,delegation_id}=input||{};
  requireKey(public_key,'ed25519');
  if (!/^[A-Za-z0-9_-]{32}$/.test(nonce||'') ||
      !Number.isSafeInteger(issued_at) || Math.abs(now()-issued_at)>90 ||
      (verb==='revoke' && (typeof delegation_id!=='string'||delegation_id.length>64)))
    throw Error('Invalid management identity or freshness');
  const payload=verb==='list'
    ? {kind:'list-agent-grants',public_key,nonce,issued_at}
    : {kind:'revoke-agent-grant',public_key,delegation_id,nonce,issued_at};
  if (!verifyAction(public_key,payload,signature))
    throw Error('Management signature rejected');
  db.exec('BEGIN IMMEDIATE');
  try {
    const known=db.prepare('SELECT 1 AS yes FROM delegations WHERE public_key=? LIMIT 1').get(public_key);
    if (!known) throw Error('Unknown delegation signing identity');
    db.prepare('INSERT INTO agent_management_nonces(public_key,nonce,created) VALUES(?,?,?)')
      .run(public_key,nonce,now());
    let result;
    if (verb==='list') {
      result={grants:db.prepare(`SELECT id,scope,audience,expires,max_uses,used,revoked,created
        FROM delegations WHERE public_key=? ORDER BY created DESC LIMIT 100`).all(public_key)
        .map(x=>({...x,scope:JSON.parse(x.scope)}))};
    } else {
      const changed=db.prepare('UPDATE delegations SET revoked=1 WHERE id=? AND public_key=? AND revoked=0')
        .run(delegation_id,public_key);
      if (changed.changes!==1) throw Error('Grant not owned by identity or already revoked');
      result={status:'revoked',grant_id:delegation_id};
    }
    db.exec('COMMIT');
    return result;
  } catch(e) { db.exec('ROLLBACK'); throw e; }
}

export function listGrants(db){
  return db.prepare('SELECT id,scope,audience,expires,max_uses,used,revoked,created,approval_session FROM delegations ORDER BY created DESC').all()
    .map(x=>({...x,scope:JSON.parse(x.scope)}));
}

export function jacobiMinEigenvalue(mat, k) {
  if (!mat || mat.length < k * k || k < 2 || k > 32) {
    throw Error('Invalid symmetric matrix dimension for Jacobi solver');
  }
  const a = new Float64Array(k * k);
  const v = new Float64Array(k * k);
  for (let i = 0; i < k * k; i++) a[i] = mat[i];
  for (let i = 0; i < k; i++) v[i * k + i] = 1.0;

  for (let sweep = 0; sweep < 48; sweep++) {
    let maxOff = 0.0;
    for (let p = 0; p < k; p++) {
      for (let q = p + 1; q < k; q++) {
        const val = Math.abs(a[p * k + q]);
        if (val > maxOff) maxOff = val;
      }
    }
    if (maxOff < 1e-14) break;
    for (let p = 0; p < k; p++) {
      for (let q = p + 1; q < k; q++) {
        const apq = a[p * k + q];
        if (Math.abs(apq) < 1e-15) continue;
        const app = a[p * k + p], aqq = a[q * k + q];
        const tau = (aqq - app) / (2.0 * apq);
        const t = tau >= 0.0
          ? 1.0 / (tau + Math.hypot(1.0, tau))
          : -1.0 / (-tau + Math.hypot(1.0, tau));
        const c = 1.0 / Math.hypot(1.0, t), s = t * c;
        a[p * k + p] = app - t * apq;
        a[q * k + q] = aqq + t * apq;
        a[p * k + q] = 0.0;
        a[q * k + p] = 0.0;
        for (let r = 0; r < k; r++) {
          if (r === p || r === q) continue;
          const arp = a[r * k + p], arq = a[r * k + q];
          a[r * k + p] = c * arp - s * arq;
          a[p * k + r] = a[r * k + p];
          a[r * k + q] = s * arp + c * arq;
          a[q * k + r] = a[r * k + q];
        }
        for (let r = 0; r < k; r++) {
          const vrp = v[r * k + p], vrq = v[r * k + q];
          v[r * k + p] = c * vrp - s * vrq;
          v[r * k + q] = s * vrp + c * vrq;
        }
      }
    }
  }

  let best = 0;
  for (let i = 1; i < k; i++) {
    if (a[i * k + i] < a[best * k + best]) best = i;
  }
  const rawMin = a[best * k + best];
  let maxRes = 0.0;
  for (let i = 0; i < k; i++) {
    let mv = 0.0;
    for (let j = 0; j < k; j++) mv += mat[i * k + j] * v[j * k + best];
    const err = Math.abs(mv - rawMin * v[i * k + best]);
    if (err > maxRes) maxRes = err;
  }
  return {
    minEigenvalue: Math.abs(rawMin) < 1e-13 ? 0.0 : rawMin,
    eigenResidual: maxRes
  };
}

function normalizeLoopEdges(edges) {
  if (!Array.isArray(edges) || edges.length < 3 || edges.length > 16) return null;
  const out = [];
  for (const e of edges) {
    if (typeof e === 'number') {
      if (!Number.isFinite(e) || e === 0) return null;
      out.push({ sign: e < 0 ? -1 : 1, weight: Math.abs(e) });
    } else if (e && typeof e === 'object') {
      const sign = e.orientation === 'mirror' ? -1
        : e.orientation === 'preserve' ? 1
        : Number(e.sign);
      const weight = e.weight === undefined ? 1.0 : Number(e.weight);
      if (!Number.isFinite(sign) || sign === 0 || !Number.isFinite(weight) || !(weight > 0)) return null;
      out.push({ sign: sign < 0 ? -1 : 1, weight });
    } else {
      return null;
    }
  }
  return out;
}

export function verifyLoopHolonomy(edges, { allowDoubleCover = false } = {}) {
  const norm = normalizeLoopEdges(edges);
  if (!norm) {
    return {
      ok: false, status: 'nonconforming_peer', reason: 'invalid_holonomy_cycle',
      cycleLength: 0, w1: 0, opposingLinks: 0, lambdaOrient: NaN,
      lambdaDoubleCover: NaN, eigenResidual: NaN,
      singleSheetConsistent: false, doubleCoverResolved: false, requiresDoubleCover: false
    };
  }
  const k = norm.length;
  const k2 = 2 * k;
  const lOrig = new Float64Array(k * k);
  const lCov = new Float64Array(k2 * k2);
  let opposingLinks = 0;

  for (let i = 0; i < k; i++) {
    const { sign: s, weight: w } = norm[i];
    if (s < 0) opposingLinks++;
    const j = (i + 1) % k;
    lOrig[i * k + i] += w;
    lOrig[j * k + j] += w;
    lOrig[i * k + j] -= s * w;
    lOrig[j * k + i] -= s * w;

    const a0 = i, a1 = i + k;
    const b0 = s < 0 ? j + k : j;
    const b1 = s < 0 ? j : j + k;
    lCov[a0 * k2 + a0] += w;
    lCov[b0 * k2 + b0] += w;
    lCov[a0 * k2 + b0] -= w;
    lCov[b0 * k2 + a0] -= w;
    lCov[a1 * k2 + a1] += w;
    lCov[b1 * k2 + b1] += w;
    lCov[a1 * k2 + b1] -= w;
    lCov[b1 * k2 + a1] -= w;
  }

  const w1 = opposingLinks & 1;
  const orig = jacobiMinEigenvalue(lOrig, k);
  const cov = jacobiMinEigenvalue(lCov, k2);
  const eigenResidual = Math.max(orig.eigenResidual, cov.eigenResidual);
  const singleSheetConsistent = w1 === 0 && orig.minEigenvalue < 1e-12 && eigenResidual < 1e-12;
  const doubleCoverResolved = cov.minEigenvalue < 1e-12 && eigenResidual < 1e-12;
  const requiresDoubleCover = w1 === 1;

  if (eigenResidual >= 1e-12 || !doubleCoverResolved) {
    return {
      ok: false, status: 'state_mismatch', reason: 'laplacian_solver_residual_exceeded',
      cycleLength: k, w1, opposingLinks,
      lambdaOrient: orig.minEigenvalue, lambdaDoubleCover: cov.minEigenvalue,
      eigenResidual, singleSheetConsistent, doubleCoverResolved, requiresDoubleCover
    };
  }
  if (w1 === 0) {
    return {
      ok: singleSheetConsistent,
      status: singleSheetConsistent ? 'verified' : 'state_mismatch',
      reason: singleSheetConsistent ? 'orientable_s1_relaxed' : 'unexpected_s1_frustration',
      cycleLength: k, w1, opposingLinks,
      lambdaOrient: orig.minEigenvalue, lambdaDoubleCover: cov.minEigenvalue,
      eigenResidual, singleSheetConsistent, doubleCoverResolved, requiresDoubleCover
    };
  }
  if (!allowDoubleCover) {
    return {
      ok: false, status: 'state_mismatch', reason: 'mobius_w1_requires_double_cover',
      cycleLength: k, w1, opposingLinks,
      lambdaOrient: orig.minEigenvalue, lambdaDoubleCover: cov.minEigenvalue,
      eigenResidual, singleSheetConsistent, doubleCoverResolved, requiresDoubleCover
    };
  }
  return {
    ok: true, status: 'verified', reason: 'mobius_double_cover_resolved',
    cycleLength: k, w1, opposingLinks,
    lambdaOrient: orig.minEigenvalue, lambdaDoubleCover: cov.minEigenvalue,
    eigenResidual, singleSheetConsistent, doubleCoverResolved, requiresDoubleCover
  };
}

function normalizeAuthorityTriad(triad) {
  if (!Array.isArray(triad) || triad.length !== 3) {
    throw Error('state_mismatch:borromean_delegation_requires_3_authorities');
  }
  const ids = triad.map(t => t?.id);
  if (ids.some(id => typeof id !== 'string' || !/^[a-zA-Z0-9_.:@-]{1,128}$/.test(id)) ||
      new Set(ids).size !== 3) {
    throw Error('state_mismatch:invalid_or_duplicate_authority_ids');
  }
  return triad.map(t => ({
    id: t.id,
    vector: t.vector ?? deriveBorromeanVector32(t.id, t.commitment ?? t.public_key ?? t.id)
  }));
}

function delegationRefId({ delegation_id, scope, audience, epoch, actor_ids, w1, requires_double_cover }) {
  const raw = canonical({ delegation_id, scope, audience, epoch, actor_ids, w1, requires_double_cover });
  return createHash('sha256').update('pricklypair.daat20-delegation.v1|').update(raw).digest().readUInt32LE(0);
}

export function bindBorromeanDelegation({
  delegation_id,
  scope,
  audience = 'pricklypair',
  epoch = 1,
  triad,
  loop_edges = [{ sign: 1 }, { sign: 1 }, { sign: 1 }],
  allow_double_cover = false,
  k0 = DAAT20_DEFAULT_K0,
  k1 = DAAT20_DEFAULT_K1,
  maxPairwiseCos2 = 0.72,
  minGramDet = 0.12
} = {}) {
  if (typeof delegation_id !== 'string' || !delegation_id || delegation_id.length > 128) {
    throw Error('Invalid delegation_id');
  }
  validateScope(scope);
  if (typeof audience !== 'string' || !audience || audience.length > 160) {
    throw Error('Invalid audience');
  }
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
    throw Error('Invalid epoch');
  }
  const holonomy = verifyLoopHolonomy(loop_edges, { allowDoubleCover: allow_double_cover });
  if (!holonomy.ok) throw Error(holonomy.status + ':' + holonomy.reason);

  const normTriad = normalizeAuthorityTriad(triad);
  const triadEval = evaluateBorromeanTriad(normTriad.map(t => t.vector), { maxPairwiseCos2, minGramDet });
  if (!triadEval.ok) throw Error(triadEval.status + ':' + triadEval.reason);

  const actorIds = normTriad.map(t => t.id);
  const detQ15 = Math.max(1, Math.min(32767, Math.round(triadEval.gramDet * 32767)));
  const relCode = (detQ15 | ((holonomy.w1 & 1) << 15) | ((holonomy.requiresDoubleCover ? 1 : 0) << 16)) >>> 0;
  const refId = delegationRefId({
    delegation_id, scope, audience, epoch, actor_ids: actorIds,
    w1: holonomy.w1, requires_double_cover: holonomy.requiresDoubleCover
  });
  const tag = holonomy.w1 === 1 ? 0x31 : 0x30;
  const daatFrame = sealDaat20({ tag, arity: 3, refId, epoch, relCode }, { k0, k1 });

  return {
    schema: 'pricklypair.daat20-delegation.v1',
    delegation_id,
    scope,
    audience,
    epoch,
    arity: 3,
    actor_ids: actorIds,
    loop_edges: normalizeLoopEdges(loop_edges),
    holonomy: {
      w1: holonomy.w1,
      opposing_links: holonomy.opposingLinks,
      lambda_orient: holonomy.lambdaOrient,
      lambda_double_cover: holonomy.lambdaDoubleCover,
      eigen_residual: holonomy.eigenResidual,
      double_cover_resolved: holonomy.doubleCoverResolved,
      requires_double_cover: holonomy.requiresDoubleCover
    },
    borromean: {
      pairwise_ok: triadEval.pairwiseOk,
      borromean_ok: triadEval.borromeanOk,
      gram_det: Number(triadEval.gramDet.toFixed(6)),
      max_cos2: Number(triadEval.maxCos2.toFixed(6))
    },
    daat20: b64(daatFrame)
  };
}

export function verifyBorromeanDelegation(
  binding,
  {
    triad = null,
    loop_edges = null,
    allow_double_cover = false,
    expected_delegation_id = null,
    expected_epoch = null,
    k0 = DAAT20_DEFAULT_K0,
    k1 = DAAT20_DEFAULT_K1,
    maxPairwiseCos2 = 0.72,
    minGramDet = 0.12
  } = {}
) {
  if (!binding || binding.schema !== 'pricklypair.daat20-delegation.v1' ||
      binding.arity !== 3 || typeof binding.daat20 !== 'string' ||
      !Array.isArray(binding.actor_ids) || binding.actor_ids.length !== 3) {
    return { ok: false, status: 'nonconforming_peer', reason: 'invalid_borromean_delegation_bundle' };
  }
  let daatBytes;
  try { daatBytes = unb64(binding.daat20); }
  catch { return { ok: false, status: 'nonconforming_peer', reason: 'invalid_daat20_encoding' }; }

  const daatCheck = verifyDaat20(daatBytes, { k0, k1, expectedArity: 3 });
  if (!daatCheck.ok) {
    return { ok: false, status: daatCheck.status, reason: daatCheck.reason, frame: daatCheck.frame };
  }
  if (expected_delegation_id !== null && binding.delegation_id !== expected_delegation_id) {
    return { ok: false, status: 'state_mismatch', reason: 'delegation_id_mismatch', frame: daatCheck.frame };
  }
  if (expected_epoch !== null && daatCheck.frame.epoch !== (expected_epoch >>> 0)) {
    return { ok: false, status: 'state_mismatch', reason: 'delegation_epoch_mismatch', frame: daatCheck.frame };
  }
  if (daatCheck.frame.epoch !== (binding.epoch >>> 0)) {
    return { ok: false, status: 'altered', reason: 'envelope_epoch_mismatch', frame: daatCheck.frame };
  }

  const holonomy = verifyLoopHolonomy(loop_edges ?? binding.loop_edges, {
    allowDoubleCover: allow_double_cover
  });
  if (!holonomy.ok) {
    return { ok: false, status: holonomy.status, reason: holonomy.reason, w1: holonomy.w1, frame: daatCheck.frame };
  }

  let gramDet = (daatCheck.frame.relCode & 0x7fff) / 32767;
  if (triad !== null) {
    let normTriad;
    try { normTriad = normalizeAuthorityTriad(triad); }
    catch { return { ok: false, status: 'state_mismatch', reason: 'invalid_authority_triad', frame: daatCheck.frame }; }
    if (normTriad.some((t, i) => t.id !== binding.actor_ids[i])) {
      return { ok: false, status: 'state_mismatch', reason: 'authority_actor_mismatch', frame: daatCheck.frame };
    }
    const triadEval = evaluateBorromeanTriad(normTriad.map(t => t.vector), { maxPairwiseCos2, minGramDet });
    if (!triadEval.ok) {
      return {
        ok: false, status: triadEval.status, reason: triadEval.reason,
        pairwiseOk: triadEval.pairwiseOk, gramDet: triadEval.gramDet, frame: daatCheck.frame
      };
    }
    gramDet = triadEval.gramDet;
    const expectedDetQ15 = Math.max(1, Math.min(32767, Math.round(triadEval.gramDet * 32767)));
    if ((daatCheck.frame.relCode & 0x7fff) !== expectedDetQ15) {
      return { ok: false, status: 'altered', reason: 'daat20_gram_det_mismatch', frame: daatCheck.frame };
    }
  }

  const encodedW1 = (daatCheck.frame.relCode >>> 15) & 1;
  if (encodedW1 !== holonomy.w1) {
    return { ok: false, status: 'altered', reason: 'daat20_holonomy_w1_mismatch', frame: daatCheck.frame };
  }

  const expectedRef = delegationRefId({
    delegation_id: binding.delegation_id,
    scope: binding.scope,
    audience: binding.audience,
    epoch: binding.epoch,
    actor_ids: binding.actor_ids,
    w1: holonomy.w1,
    requires_double_cover: holonomy.requiresDoubleCover
  });
  if (daatCheck.frame.refId !== expectedRef) {
    return { ok: false, status: 'altered', reason: 'daat20_delegation_ref_mismatch', frame: daatCheck.frame };
  }

  return {
    ok: true,
    status: 'verified',
    reason: 'ok',
    w1: holonomy.w1,
    lambdaOrient: holonomy.lambdaOrient,
    lambdaDoubleCover: holonomy.lambdaDoubleCover,
    gramDet,
    frame: daatCheck.frame
  };
}
