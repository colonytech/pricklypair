import { randomBytes, createCipheriv, createDecipheriv, scryptSync,
         createPublicKey, createPrivateKey, generateKeyPairSync, diffieHellman,
         hkdfSync, createHash, timingSafeEqual } from 'node:crypto';
import { world, b64, unb64, now, canonical } from './store.mjs';
import { loadPricklypairCoreWasm } from './core_wasm.mjs';

function validID(id) { if(typeof id!=='string'||!/^[a-zA-Z0-9_.:@-]{1,128}$/.test(id))throw Error('Invalid vault item ID'); }
function derive(phrase,salt){
  if(typeof phrase!=='string'||phrase.length<16||phrase.length>2048)
    throw Error('Use a high-entropy vault recovery phrase of at least 16 characters');
  const key=scryptSync(Buffer.from(phrase,'utf8'),Buffer.from(salt),32,
    {N:1<<15,r:8,p:1,maxmem:256*1024*1024});
  return key;
}
function encrypt(key,data,aad) {
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(Buffer.from(aad));
  const payload=Buffer.concat([cipher.update(data),cipher.final(),cipher.getAuthTag()]);
  return {nonce:b64(nonce),ciphertext:b64(payload)};
}
function decrypt(key,record,aad){
  try {
    const nonce=unb64(record.nonce),bytes=unb64(record.ciphertext);
    if(nonce.length!==12||bytes.length<17)throw Error('Invalid encryption record');
    const decipher=createDecipheriv('aes-256-gcm',key,nonce);
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(bytes.subarray(bytes.length-16));
    return Buffer.concat([decipher.update(bytes.subarray(0,-16)),decipher.final()]);
  }catch{throw Error('Vault phrase incorrect or ciphertext failed authentication');}
}
export function installVaultTables(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS vault_config(
    world_id TEXT PRIMARY KEY REFERENCES worlds(id),
    salt TEXT NOT NULL,check_nonce TEXT NOT NULL,check_cipher TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,created INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS vault_items(
    id TEXT NOT NULL,world_id TEXT NOT NULL REFERENCES worlds(id),
    nonce TEXT NOT NULL,ciphertext TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1,
    created INTEGER NOT NULL,updated INTEGER NOT NULL,
    PRIMARY KEY(world_id,id)
  );`);
}
export function initVault(db,phrase) {
  installVaultTables(db);
  const w=world(db);
  if(db.prepare('SELECT world_id FROM vault_config WHERE world_id=?').get(w.id))
    throw Error('Vault already initialized');
  const salt=randomBytes(16),key=derive(phrase,salt);
  try{
    const probe=encrypt(key,Buffer.from('pricklypair.vault.check.v1'),w.id+'|vault-check');
    db.prepare('INSERT INTO vault_config(world_id,salt,check_nonce,check_cipher,created) VALUES(?,?,?,?,?)')
      .run(w.id,b64(salt),probe.nonce,probe.ciphertext,now());
    return {status:'initialized',encryption:'AES-256-GCM',kdf:'scrypt N=32768 r=8 p=1'};
  }finally{key.fill(0);}
}
export function unlock(db,phrase){
  installVaultTables(db);
  const w=world(db), cfg=db.prepare('SELECT * FROM vault_config WHERE world_id=?').get(w.id);
  if(!cfg)throw Error('Initialize the vault with pricklypair vault init');
  const key=derive(phrase,unb64(cfg.salt));
  try{
    const plain=decrypt(key,{nonce:cfg.check_nonce,ciphertext:cfg.check_cipher},w.id+'|vault-check');
    if(plain.toString('utf8')!=='pricklypair.vault.check.v1')throw Error('Vault check failed');
    return key;
  }catch(e){key.fill(0);throw e;}
}
export function putVault(db,phrase,id,value,{replace=false}={}){
  validID(id);
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Vault value must be a JSON object');
  const plain=Buffer.from(canonical(value));
  if(plain.length>65536)throw Error('Vault item exceeds 64KiB');
  const w=world(db),key=unlock(db,phrase);
  try{
    if(!replace&&db.prepare('SELECT id FROM vault_items WHERE world_id=? AND id=?').get(w.id,id))
      throw Error('Item already exists. Set --replace explicitly');
    const item=encrypt(key,plain,w.id+'|'+id+'|1');
    db.prepare(`INSERT INTO vault_items(id,world_id,nonce,ciphertext,version,created,updated)
      VALUES(?,?,?,?,1,?,?)
      ON CONFLICT(world_id,id) DO UPDATE SET nonce=excluded.nonce,
        ciphertext=excluded.ciphertext,updated=excluded.updated`)
      .run(id,w.id,item.nonce,item.ciphertext,now(),now());
    return {id,status:'stored_encrypted',payload_bytes:plain.length};
  }finally{key.fill(0);plain.fill(0);}
}
export function getVault(db,phrase,id){
  validID(id);
  const w=world(db),key=unlock(db,phrase);
  try{
    const row=db.prepare('SELECT * FROM vault_items WHERE world_id=? AND id=?').get(w.id,id);
    if(!row)throw Error('Unknown vault item');
    const plain=decrypt(key,row,w.id+'|'+id+'|1');
    try{return JSON.parse(plain.toString('utf8'));}
    finally{plain.fill(0);}
  }finally{key.fill(0);}
}
export function listVault(db,phrase){
  const key=unlock(db,phrase);
  try {
    const w=world(db);
    return db.prepare('SELECT id,version,created,updated FROM vault_items WHERE world_id=? ORDER BY id').all(w.id);
  }finally{key.fill(0);}
}
export function removeVault(db,phrase,id){
  validID(id);
  const key=unlock(db,phrase);key.fill(0);
  const w=world(db);
  return db.prepare('DELETE FROM vault_items WHERE world_id=? AND id=?').run(w.id,id).changes;
}
export function sealForAgent(value,recipientPublic){
  let pub;
  try{pub=createPublicKey({key:unb64(recipientPublic),format:'der',type:'spki'});}
  catch{throw Error('Invalid recipient public key');}
  if(pub.asymmetricKeyType!=='x25519')throw Error('Recipient encryption key must be X25519');
  const ephemeral=generateKeyPairSync('x25519');
  const secret=diffieHellman({privateKey:ephemeral.privateKey,publicKey:pub});
  const salt=randomBytes(16),info=Buffer.from('pricklypair.vault.export.v1');
  const key=Buffer.from(hkdfSync('sha256',secret,salt,info,32));
  const payload=Buffer.from(canonical(value));
  try {
    const wrapped=encrypt(key,payload,'pricklypair.vault.export.v1');
    return {schema:'pricklypair.sealed-export.v1',
      ephemeral_public_key:b64(ephemeral.publicKey.export({format:'der',type:'spki'})),
      salt:b64(salt),...wrapped, warning:'Recipient can copy and retain the exported secret'};
  }finally{key.fill(0);secret.fill(0);payload.fill(0);}
}
export function openAgentEnvelope(envelope,privatePem){
  if(envelope?.schema!=='pricklypair.sealed-export.v1')throw Error('Unknown export format');
  const priv=createPrivateKey(privatePem);
  if(priv.asymmetricKeyType!=='x25519')throw Error('Expected X25519 private key');
  const pub=createPublicKey({key:unb64(envelope.ephemeral_public_key),format:'der',type:'spki'});
  if(pub.asymmetricKeyType!=='x25519')throw Error('Bad sender key');
  const secret=diffieHellman({privateKey:priv,publicKey:pub});
  const key=Buffer.from(hkdfSync('sha256',secret,unb64(envelope.salt),
    Buffer.from('pricklypair.vault.export.v1'),32));
  try {
    const bytes=decrypt(key,envelope,'pricklypair.vault.export.v1');
    try{return JSON.parse(bytes.toString('utf8'));}
    finally{bytes.fill(0);}
  }finally{key.fill(0);secret.fill(0);}
}

export const DAAT20_BYTES = 20;
export const DAAT20_MAGIC = 0xda02;
export const DAAT20_DEFAULT_K0 = 0x7012cafe2026a5a5n;
export const DAAT20_DEFAULT_K1 = 0x9e3779b97f4a7c15n;
const MASK64 = 0xffffffffffffffffn;

export function arxMix64(x, k) {
  const core = loadPricklypairCoreWasm();
  return BigInt.asUintN(64, core.ex.pp_arx_mix64(BigInt(x) & MASK64, BigInt(k) & MASK64));
}

export function sealDaat20(
  { tag = 0, arity = 3, refId = 0, epoch = 0, relCode = 0 } = {},
  { k0 = DAAT20_DEFAULT_K0, k1 = DAAT20_DEFAULT_K1 } = {}
) {
  const core = loadPricklypairCoreWasm();
  if (core.ex.pp_daat20_seal(tag & 0xff, arity & 0xff, refId >>> 0, epoch >>> 0, relCode >>> 0,
                             BigInt(k0) & MASK64, BigInt(k1) & MASK64) !== 0) {
    throw Error('pp_daat20_seal failed');
  }
  return Buffer.from(core.daatView);
}

export function readDaat20(frame) {
  if (!(frame instanceof Uint8Array) || frame.byteLength !== DAAT20_BYTES) return null;
  const buf = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength);
  const magic = buf.readUInt16LE(0);
  if (magic !== DAAT20_MAGIC) return null;
  return {
    magic,
    tag: buf.readUInt8(2),
    arity: buf.readUInt8(3),
    refId: buf.readUInt32LE(4),
    epoch: buf.readUInt32LE(8),
    relCode: buf.readUInt32LE(12),
    mac32: buf.readUInt32LE(16)
  };
}

export function verifyDaat20(
  frame,
  { k0 = DAAT20_DEFAULT_K0, k1 = DAAT20_DEFAULT_K1, expectedArity = null } = {}
) {
  if (!(frame instanceof Uint8Array) || frame.byteLength !== DAAT20_BYTES) {
    return { ok: false, status: 'nonconforming_peer', reason: 'daat20_length_mismatch', frame: null };
  }
  const core = loadPricklypairCoreWasm();
  const buf = Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength);
  core.daatView.set(buf, 0);
  const expArity = expectedArity === null ? -1 : (expectedArity | 0);
  const rc = core.ex.pp_daat20_verify(BigInt(k0) & MASK64, BigInt(k1) & MASK64, expArity);
  if (rc === -1) {
    return { ok: false, status: 'altered', reason: 'daat20_magic_mismatch', frame: null };
  }
  const parsed = readDaat20(buf);
  if (rc === -2) {
    return { ok: false, status: 'altered', reason: 'daat20_mac32_mismatch', frame: parsed };
  }
  if (rc === -3) {
    return { ok: false, status: 'state_mismatch', reason: 'daat20_arity_mismatch', frame: parsed };
  }
  if (rc !== 0) {
    return { ok: false, status: 'altered', reason: 'daat20_verify_failed', frame: parsed };
  }
  return { ok: true, status: 'verified', reason: 'ok', frame: parsed };
}

export function deriveBorromeanVector32(domain, material) {
  const matBuf = Buffer.isBuffer(material) ? material
    : material instanceof Uint8Array ? Buffer.from(material)
    : Buffer.from(String(material), 'utf8');
  const h0 = createHash('sha256').update('pricklypair.daat20.axis0.v1|').update(String(domain)).update('|').update(matBuf).digest();
  const h1 = createHash('sha256').update('pricklypair.daat20.axis1.v1|').update(String(domain)).update('|').update(matBuf).digest();
  const core = loadPricklypairCoreWasm();
  core.raw64View.set(h0, 0);
  core.raw64View.set(h1, 32);
  core.ex.pp_borromean_normalize_raw64();
  return Float64Array.from(core.triadAView.subarray(0, 32));
}

export function evaluateBorromeanTriad(
  vectors,
  { maxPairwiseCos2 = 0.72, minGramDet = 0.12 } = {}
) {
  if (!Array.isArray(vectors) || vectors.length !== 3) {
    return { ok: false, status: 'nonconforming_peer', reason: 'borromean_requires_arity_3',
      pairwiseOk: false, borromeanOk: false, cosines: [0, 0, 0], maxCos2: 1, gramDet: 0 };
  }
  const [a, b, c] = vectors;
  const dim = a?.length ?? 0;
  const core = loadPricklypairCoreWasm();
  if (dim < 3 || dim > core.triadMaxDim || b?.length !== dim || c?.length !== dim) {
    return { ok: false, status: 'nonconforming_peer', reason: 'borromean_dimension_mismatch',
      pairwiseOk: false, borromeanOk: false, cosines: [0, 0, 0], maxCos2: 1, gramDet: 0 };
  }
  for (let i = 0; i < dim; i++) {
    core.triadAView[i] = Number(a[i]);
    core.triadBView[i] = Number(b[i]);
    core.triadCView[i] = Number(c[i]);
  }
  const rc = core.ex.pp_borromean_eval(dim, maxPairwiseCos2, minGramDet);
  const res = core.readBorromeanResult();
  if (rc === 2) {
    return { ok: false, status: 'state_mismatch', reason: 'degenerate_projection_vector',
      pairwiseOk: false, borromeanOk: false, cosines: [0, 0, 0], maxCos2: 1, gramDet: 0 };
  }
  if (rc === 3) {
    return { ok: false, status: 'state_mismatch', reason: 'pairwise_dependence_rejected',
      pairwiseOk: false, borromeanOk: false, cosines: res.cosines, maxCos2: res.maxCos2, gramDet: res.gramDet };
  }
  if (rc === 4) {
    return { ok: false, status: 'state_mismatch', reason: 'coplanar_borromean_forgery',
      pairwiseOk: true, borromeanOk: false, cosines: res.cosines, maxCos2: res.maxCos2, gramDet: res.gramDet };
  }
  if (rc !== 0) {
    return { ok: false, status: 'nonconforming_peer', reason: 'borromean_dimension_mismatch',
      pairwiseOk: false, borromeanOk: false, cosines: [0, 0, 0], maxCos2: 1, gramDet: 0 };
  }
  return { ok: true, status: 'verified', reason: 'ok',
    pairwiseOk: true, borromeanOk: true, cosines: res.cosines, maxCos2: res.maxCos2, gramDet: res.gramDet };
}

function normalizeTriadShares(shares) {
  if (!Array.isArray(shares) || shares.length !== 3) throw Error('state_mismatch:borromean_requires_3_shares');
  const ids = shares.map(s => s?.id);
  ids.forEach(validID);
  if (new Set(ids).size !== 3) throw Error('state_mismatch:duplicate_quorum_share_id');
  return shares.map(s => {
    const secret = Buffer.isBuffer(s.secret) ? Buffer.from(s.secret)
      : s.secret instanceof Uint8Array ? Buffer.from(s.secret)
      : typeof s.secret === 'string' ? Buffer.from(s.secret, 'utf8') : null;
    if (!secret || secret.length < 16) throw Error('state_mismatch:quorum_share_entropy_too_short');
    const vector = s.vector ?? deriveBorromeanVector32(s.id, secret);
    return { id: s.id, secret, vector };
  });
}

function quorumRefId(aad, ciphertextB64) {
  return createHash('sha256').update(aad).update('|').update(ciphertextB64).digest().readUInt32LE(0);
}

export function sealBorromeanVaultQuorum(
  value,
  shares,
  { epoch = 1, tag = 0x03, k0 = DAAT20_DEFAULT_K0, k1 = DAAT20_DEFAULT_K1,
    maxPairwiseCos2 = 0.72, minGramDet = 0.12 } = {}
) {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw Error('Vault value must be a JSON object');
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff)
    throw Error('Invalid quorum epoch');
  const norm = normalizeTriadShares(shares);
  try {
    const triad = evaluateBorromeanTriad(norm.map(s => s.vector), { maxPairwiseCos2, minGramDet });
    if (!triad.ok) throw Error(triad.status + ':' + triad.reason);
    const shareIds = norm.map(s => s.id);
    const detQ15 = Math.max(1, Math.min(32767, Math.round(triad.gramDet * 32767)));
    const relCode = (detQ15 | ((tag & 0xff) << 16)) >>> 0;
    const salt = randomBytes(16);
    const ikm = Buffer.concat(norm.map(s => createHash('sha256').update(s.id + '|').update(s.secret).digest()));
    const info = Buffer.from('pricklypair.daat20-quorum-seal.v1|' + shareIds.join(','));
    const key = Buffer.from(hkdfSync('sha256', ikm, salt, info, 32));
    const payload = Buffer.from(canonical(value));
    const aad = 'pricklypair.daat20-quorum-seal.v1|' + shareIds.join(',') + '|' + epoch + '|' + relCode;
    try {
      const wrapped = encrypt(key, payload, aad);
      const refId = quorumRefId(aad, wrapped.ciphertext);
      const daatFrame = sealDaat20({ tag, arity: 3, refId, epoch, relCode }, { k0, k1 });
      return {
        schema: 'pricklypair.daat20-quorum-seal.v1',
        arity: 3,
        epoch,
        share_ids: shareIds,
        salt: b64(salt),
        ...wrapped,
        daat20: b64(daatFrame),
        gram_det: Number(triad.gramDet.toFixed(6))
      };
    } finally {
      key.fill(0); ikm.fill(0); payload.fill(0);
    }
  } finally {
    norm.forEach(s => s.secret.fill(0));
  }
}

export function openBorromeanVaultQuorum(
  envelope,
  shares,
  { expectedEpoch = null, k0 = DAAT20_DEFAULT_K0, k1 = DAAT20_DEFAULT_K1,
    maxPairwiseCos2 = 0.72, minGramDet = 0.12 } = {}
) {
  if (envelope?.schema !== 'pricklypair.daat20-quorum-seal.v1' || envelope?.arity !== 3 ||
      typeof envelope.daat20 !== 'string' || !Array.isArray(envelope.share_ids) ||
      envelope.share_ids.length !== 3) {
    throw Error('nonconforming_peer:invalid_daat20_quorum_envelope');
  }
  const daatBytes = unb64(envelope.daat20);
  const daatCheck = verifyDaat20(daatBytes, { k0, k1, expectedArity: 3 });
  if (!daatCheck.ok) throw Error(daatCheck.status + ':' + daatCheck.reason);
  if (expectedEpoch !== null && daatCheck.frame.epoch !== (expectedEpoch >>> 0)) {
    throw Error('state_mismatch:daat20_epoch_mismatch');
  }
  if (daatCheck.frame.epoch !== (envelope.epoch >>> 0)) {
    throw Error('altered:daat20_envelope_epoch_mismatch');
  }
  const norm = normalizeTriadShares(shares);
  try {
    if (norm.some((s, i) => s.id !== envelope.share_ids[i])) {
      throw Error('state_mismatch:quorum_share_order_mismatch');
    }
    const triad = evaluateBorromeanTriad(norm.map(s => s.vector), { maxPairwiseCos2, minGramDet });
    if (!triad.ok) throw Error(triad.status + ':' + triad.reason);
    const aad = 'pricklypair.daat20-quorum-seal.v1|' + envelope.share_ids.join(',') + '|' +
      daatCheck.frame.epoch + '|' + daatCheck.frame.relCode;
    const expectedRef = quorumRefId(aad, envelope.ciphertext);
    if (daatCheck.frame.refId !== expectedRef) {
      throw Error('altered:daat20_ref_id_mismatch');
    }
    const ikm = Buffer.concat(norm.map(s => createHash('sha256').update(s.id + '|').update(s.secret).digest()));
    const info = Buffer.from('pricklypair.daat20-quorum-seal.v1|' + envelope.share_ids.join(','));
    const key = Buffer.from(hkdfSync('sha256', ikm, unb64(envelope.salt), info, 32));
    try {
      const plain = decrypt(key, envelope, aad);
      try { return JSON.parse(plain.toString('utf8')); }
      finally { plain.fill(0); }
    } finally {
      key.fill(0); ikm.fill(0);
    }
  } finally {
    norm.forEach(s => s.secret.fill(0));
  }
}
