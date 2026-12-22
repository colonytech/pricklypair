// zkqx/1 bound mode, adapted from colonytech/zkqx. See vendor/zkqx/NOTICE.
// Each role needs a fresh, authenticated peer setup for every attempt.
// The caller consumes persisted state before entering seal or open.
import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import sodium from 'libsodium-wrappers-sumo';

export const MAX_MESSAGE_BYTES = 32768;
const zero = Buffer.alloc(32);
const label = name => Buffer.from('zkqx/1/' + name + '/');
const join = (...parts) => Buffer.concat(parts);
const hash = (...parts) => Buffer.from(sodium.crypto_hash_sha512(join(...parts)));
const base = x => sodium.crypto_scalarmult_ristretto255_base(x);
const random = () => sodium.crypto_core_ristretto255_scalar_random();

function check(condition) {
  if (!condition) throw Error('Invalid zkqx/1 bound exchange');
}

function point(p) {
  check(p.length === 32 && !timingSafeEqual(p, zero) && sodium.crypto_core_ristretto255_is_valid_point(p));
  return p;
}

function scalar(x) {
  check(x.length === 32 && !timingSafeEqual(x, zero));
  const padded = join(x, zero);
  const reduced = sodium.crypto_core_ristretto255_scalar_reduce(padded);
  try { check(timingSafeEqual(x, reduced)); }
  finally { padded.fill(0); reduced.fill(0); }
  return x;
}

// Upstream framing uses the qbit register. The transmitted bits are ciphertext.
let codec;
function phase(encode, input) {
  check(input.length >= 16 && input.length <= MAX_MESSAGE_BYTES + 16);
  codec ??= new WebAssembly.Module(readFileSync(new URL('../wasm/zkqx-phase.wasm', import.meta.url)));
  const { memory, __heap_base, phase_encode, phase_decode } = new WebAssembly.Instance(codec).exports;
  const start = __heap_base.value;
  const frame = new Uint8Array(memory.buffer, start, input.length);
  frame.set(input);
  check((encode ? phase_encode : phase_decode)(start, input.length) === 0);
  return Buffer.from(frame);
}

export async function setup(role) {
  check(role === 'send' || role === 'receive');
  await sodium.ready;
  const { publicKey, privateKey } = sodium.crypto_kx_keypair();
  const extra = role === 'receive' ? random() : null;
  try {
    return {
      publicKey: extra ? join(publicKey, base(extra)) : Buffer.from(publicKey),
      secretKey: extra ? join(privateKey, extra) : Buffer.from(privateKey)
    };
  } finally {
    privateKey.fill(0);
    extra?.fill(0);
  }
}

function exchange(sending, { publicKey, secretKey }, peer, run) {
  check(Buffer.isBuffer(secretKey));
  let keys;
  try {
    const [a, b] = sending ? [publicKey, peer] : [peer, publicKey];
    check(Buffer.isBuffer(a) && a.length === 32 && Buffer.isBuffer(b) && b.length === 64);
    check(secretKey.length === publicKey.length && !a.equals(b.subarray(0, 32)));
    const x = secretKey.subarray(0, 32);
    check(!timingSafeEqual(x, zero));
    check(timingSafeEqual(sodium.crypto_scalarmult_base(x), publicKey.subarray(0, 32)));
    const receiverPoint = point(b.subarray(32));
    const ad = join(label('bound'), a, b);
    const nonce = sodium.crypto_generichash(24, join(label('nonce'), ad), null);
    keys = sending ? sodium.crypto_kx_client_session_keys(a, x, b.subarray(0, 32))
                   : sodium.crypto_kx_server_session_keys(b.subarray(0, 32), x, a);
    return run({
      ad, nonce, receiverPoint,
      key: sending ? keys.sharedTx : keys.sharedRx,
      witnessKey: sending ? keys.sharedRx : keys.sharedTx
    });
  } finally {
    secretKey.fill(0);
    keys?.sharedTx.fill(0);
    keys?.sharedRx.fill(0);
  }
}

function statement({ ad, witnessKey, receiverPoint }, wire, message) {
  const context = hash(label('frame'), ad, wire);
  const input = join(label('recovered'), context, message);
  const wide = sodium.crypto_generichash(64, input, witnessKey);
  try {
    const w = scalar(sodium.crypto_core_ristretto255_scalar_reduce(wide));
    return { context, points: [base(w), receiverPoint], w };
  } finally {
    input.fill(0);
    wide.fill(0);
  }
}

function challenge(context, points, commitments) {
  const transcript = hash(label('ristretto255/schnorr'), Buffer.of(2), context, ...points, ...commitments);
  return sodium.crypto_core_ristretto255_scalar_reduce(transcript);
}

function prove({ context, points, w }, receiverSecret) {
  const witnesses = [w, scalar(receiverSecret)];
  check(timingSafeEqual(base(receiverSecret), points[1]));
  for (;;) {
    const r = [random(), random()];
    try {
      const c = challenge(context, points, r.map(base));
      const z = r.map((value, i) => {
        const product = sodium.crypto_core_ristretto255_scalar_mul(c, witnesses[i]);
        try { return sodium.crypto_core_ristretto255_scalar_sub(value, product); }
        finally { product.fill(0); }
      });
      if ([c, ...z].every(x => !timingSafeEqual(x, zero))) return join(c, ...z);
    } finally {
      for (const value of r) value.fill(0);
    }
  }
}

export async function seal(sender, receiverPublic, message) {
  await sodium.ready;
  return exchange(true, sender, receiverPublic, session => {
    check(Buffer.isBuffer(message) && message.length <= MAX_MESSAGE_BYTES);
    const { ad, nonce, key } = session;
    const wire = phase(true, sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(message, ad, null, nonce, key));
    const { context, points, w } = statement(session, wire, message);
    w.fill(0);
    return { wire, pending: join(context, ...points) };
  });
}

export async function open(receiver, senderPublic, wire) {
  await sodium.ready;
  return exchange(false, receiver, senderPublic, session => {
    check(Buffer.isBuffer(wire));
    const { ad, nonce, key } = session;
    const clear = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, phase(false, wire), ad, nonce, key);
    try {
      const s = statement(session, wire, clear);
      try {
        const proof = prove(s, receiver.secretKey.subarray(32));
        return { message: Buffer.from(clear), proof };
      } finally { s.w.fill(0); }
    } finally { clear.fill(0); }
  });
}

export async function verify(pending, proof) {
  await sodium.ready;
  check(Buffer.isBuffer(pending) && pending.length === 128);
  check(Buffer.isBuffer(proof) && proof.length === 96);
  const context = pending.subarray(0, 64);
  const points = [point(pending.subarray(64, 96)), point(pending.subarray(96))];
  const c = scalar(proof.subarray(0, 32));
  const commitments = points.map((p, i) => {
    const z = scalar(proof.subarray(32 + 32 * i, 64 + 32 * i));
    return point(sodium.crypto_core_ristretto255_add(base(z), sodium.crypto_scalarmult_ristretto255(c, p)));
  });
  check(timingSafeEqual(c, challenge(context, points, commitments)));
  return true;
}
