// Optional cross-implementation check. Run node test/zkqx-interop.mjs [path/to/zkqx].
// Failure modes: nonmatching frame or proof layout, public setup order, binary
// truncation, accepting an unrelated receipt, or a second use of a local key.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setup, seal, open, verify, MAX_MESSAGE_BYTES } from '../src/zkqx.mjs';

const upstream = resolve(process.argv[2] || fileURLToPath(new URL('../../zkqx/', import.meta.url)));
if (!existsSync(join(upstream, 'zkqx', 'receipt.py'))) {
  throw Error('Supply the path to the official zkqx checkout. See vendor/zkqx/NOTICE.');
}
const temp = mkdtempSync(join(tmpdir(), 'pricklypair-interop-'));
const run = (command, args) => execFileSync(command, args, { cwd: temp, encoding: 'utf8' });
const cli = (...args) => JSON.parse(run('python3', ['-m', 'zkqx', ...args]));
const prepare = (role, name) => Buffer.from(cli('setup', role, '--mode', 'bound', '--state', name).public, 'hex');
const read = file => readFileSync(join(temp, file));
const write = (file, data) => writeFileSync(join(temp, file), data, { mode: 0o600, flag: 'wx' });

try {
  // Keep the reference tree read-only and build its native codec in isolation.
  for (const name of ['zkqx', 'makefile', 'native', 'vendor/qbit/native']) {
    cpSync(join(upstream, name), join(temp, name), { recursive: true });
  }
  run('make', ['all']);
  const vectors = [Buffer.alloc(0), Buffer.from(Array.from({length:256}, (_, i) => i)),
    Buffer.alloc(MAX_MESSAGE_BYTES, 0xa5)];
  let previous;
  for (const [i, input] of vectors.entries()) {
    const sender = await setup('send');
    const receiverPublic = prepare('receive', 'receiver');
    const { wire, pending } = await seal(sender, receiverPublic, input);
    assert.equal(wire.length, input.length + 16);
    assert.equal(pending.length, 128);
    await assert.rejects(seal(sender, receiverPublic, input));
    write('wire' + i, wire);
    const recovered = cli('open', '--state', 'receiver', '--peer', sender.publicKey.toString('hex'),
      '--frame', 'wire' + i, '--output', 'output' + i, '--receipt', 'proof' + i);
    assert.equal(recovered.status, 'recovered');
    assert.deepEqual(read('output' + i), input);
    const reply = read('proof' + i);
    assert.equal(reply.length, 96);
    assert.equal(await verify(pending, reply), true);
    if (previous) await assert.rejects(verify(pending, previous));
    previous = reply;
    await assert.rejects(verify(pending, Buffer.alloc(0)));
    await assert.rejects(verify(pending, reply.subarray(0, 64)));

    const receiver = await setup('receive');
    const senderPublic = prepare('send', 'sender');
    write('input' + i, input);
    const sealed = cli('seal', '--state', 'sender', '--peer', receiver.publicKey.toString('hex'),
      '--input', 'input' + i, '--frame', 'frame' + i, '--pending', 'pending');
    assert.equal(sealed.status, 'sealed');
    const { message, proof } = await open(receiver, senderPublic, read('frame' + i));
    assert.deepEqual(message, input);
    assert.equal(proof.length, 96);
    write('reply' + i, proof);
    const confirmed = cli('verify', '--pending', 'pending', '--receipt', 'reply' + i);
    assert.equal(confirmed.status, 'confirmed');
    console.log('zkqx/1 bound, both directions confirmed, bytes:', input.length);
  }
  const a = await setup('send'), b = await setup('receive');
  const { wire } = await seal(a, b.publicKey, Buffer.from('synthetic'));
  wire[0] ^= 1;
  await assert.rejects(open(b, a.publicKey, wire));
  wire[0] ^= 1;
  await assert.rejects(open(b, a.publicKey, wire));
  console.log('negative controls passed');
} finally {
  rmSync(temp, { recursive: true, force: true });
}
