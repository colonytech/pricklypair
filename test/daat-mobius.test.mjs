import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { b64, unb64, openStore, initWorld } from '../src/store.mjs';
import { createWorker } from '../src/server.mjs';
import {
  DAAT20_BYTES,
  DAAT20_MAGIC,
  sealDaat20,
  readDaat20,
  verifyDaat20,
  evaluateBorromeanTriad,
  sealBorromeanVaultQuorum,
  openBorromeanVaultQuorum
} from '../src/vault.mjs';
import {
  verifyLoopHolonomy,
  bindBorromeanDelegation,
  verifyBorromeanDelegation
} from '../src/delegation.mjs';

test('signed Z/2Z loop-holonomy w_1 relaxes orientable S^1 cycles and resolves odd Mobius twists on 2K double cover', () => {
  // Even mirrored chart crossings (w_1 = 0): 0 and 2 orientation reversals both relax on single-sheet S^1.
  const untwisted = verifyLoopHolonomy([1, 1, 1, 1, 1]);
  assert.equal(untwisted.ok, true);
  assert.equal(untwisted.status, 'verified');
  assert.equal(untwisted.w1, 0);
  assert.equal(untwisted.opposingLinks, 0);
  assert.equal(untwisted.singleSheetConsistent, true);
  assert.equal(untwisted.requiresDoubleCover, false);
  assert(untwisted.lambdaOrient < 1e-12);
  assert(untwisted.lambdaDoubleCover < 1e-12);
  assert(untwisted.eigenResidual < 1e-12);

  const twoMirrors = verifyLoopHolonomy([
    { orientation: 'preserve', weight: 1.15 },
    { orientation: 'mirror', weight: 0.92 },
    { orientation: 'preserve', weight: 1.24 },
    { orientation: 'mirror', weight: 0.88 },
    { orientation: 'preserve', weight: 1.08 }
  ]);
  assert.equal(twoMirrors.ok, true);
  assert.equal(twoMirrors.w1, 0);
  assert.equal(twoMirrors.opposingLinks, 2);
  assert.equal(twoMirrors.singleSheetConsistent, true);
  assert(twoMirrors.lambdaOrient < 1e-12);
  assert(twoMirrors.eigenResidual < 1e-12);

  // Odd opposing cycle (w_1 = 1, K = 5 with one -1 gauge link): frustrated on S^1 (2 - 2*cos(pi/5) ~= 0.381966),
  // refused on single sheet, and unwound to 0.0 on the 2K = 10 orientable double cover.
  const mobiusSingleSheet = verifyLoopHolonomy([1, 1, 1, 1, -1], { allowDoubleCover: false });
  assert.equal(mobiusSingleSheet.ok, false);
  assert.equal(mobiusSingleSheet.status, 'state_mismatch');
  assert.equal(mobiusSingleSheet.reason, 'mobius_w1_requires_double_cover');
  assert.equal(mobiusSingleSheet.w1, 1);
  assert.equal(mobiusSingleSheet.singleSheetConsistent, false);
  assert.equal(mobiusSingleSheet.requiresDoubleCover, true);
  const expectedFrustration = 2 - 2 * Math.cos(Math.PI / 5);
  assert(Math.abs(mobiusSingleSheet.lambdaOrient - expectedFrustration) < 1e-12);
  assert(mobiusSingleSheet.lambdaDoubleCover < 1e-12);
  assert(mobiusSingleSheet.eigenResidual < 1e-12);

  const mobiusDoubleCover = verifyLoopHolonomy([1, 1, 1, 1, -1], { allowDoubleCover: true });
  assert.equal(mobiusDoubleCover.ok, true);
  assert.equal(mobiusDoubleCover.status, 'verified');
  assert.equal(mobiusDoubleCover.reason, 'mobius_double_cover_resolved');
  assert.equal(mobiusDoubleCover.w1, 1);
  assert.equal(mobiusDoubleCover.doubleCoverResolved, true);
  assert(mobiusDoubleCover.lambdaDoubleCover < 1e-12);

  // Malformed cycle negative controls fail closed.
  assert.equal(verifyLoopHolonomy([1, -1]).ok, false);
  assert.equal(verifyLoopHolonomy([1, 0, 1]).ok, false);
});

test('Da\'at-20 witness enforces exhaustive 160/160 single-bit altered rejection', () => {
  const frame = sealDaat20({
    tag: 0x31,
    arity: 3,
    refId: 0x89abcdef,
    epoch: 42,
    relCode: 0x00017fff
  });
  assert.equal(frame.length, DAAT20_BYTES);
  const parsed = readDaat20(frame);
  assert.equal(parsed.magic, DAAT20_MAGIC);
  assert.equal(parsed.arity, 3);
  assert.equal(verifyDaat20(frame, { expectedArity: 3 }).ok, true);

  let rejected = 0;
  for (let bit = 0; bit < 160; bit++) {
    const mutated = Buffer.from(frame);
    mutated[bit >>> 3] ^= 1 << (bit & 7);
    const res = verifyDaat20(mutated, { expectedArity: 3 });
    assert.equal(res.ok, false, `bit ${bit} was not rejected`);
    assert.equal(res.status, 'altered', `bit ${bit} did not report altered status`);
    rejected++;
  }
  assert.equal(rejected, 160);
});

test('3-arity Da\'at-20 Borromean quorum catches 3-way coplanar forgery passing all 2-arity pairwise checks', () => {
  const dim = 32;
  const uA = new Float64Array(dim);
  const uB = new Float64Array(dim);
  const uOrth = new Float64Array(dim);
  uA[0] = 1.0;
  uB[1] = 1.0;
  uOrth[2] = 1.0;

  // Genuine orthogonal triad (North, South, Seam): det(G_3) == 1.0.
  const validTriad = evaluateBorromeanTriad([uA, uB, uOrth]);
  assert.equal(validTriad.ok, true);
  assert.equal(validTriad.status, 'verified');
  assert.equal(validTriad.pairwiseOk, true);
  assert.equal(validTriad.borromeanOk, true);
  assert(Math.abs(validTriad.gramDet - 1.0) < 1e-12);

  // Coplanar 3-way forgery: uForge = (uA + uB) / sqrt(2).
  // Pairwise squared cosines are (0.0, 0.5, 0.5) <= 0.72 — EVERY 2-arity check passes,
  // yet det(G_3) == 0.0 so the 3-arity Borromean check deterministically refuses it.
  const invSqrt2 = Math.SQRT1_2;
  const uForge = new Float64Array(dim);
  uForge[0] = invSqrt2;
  uForge[1] = invSqrt2;

  const coplanarCheck = evaluateBorromeanTriad([uA, uB, uForge]);
  assert.equal(coplanarCheck.pairwiseOk, true);
  assert.equal(coplanarCheck.borromeanOk, false);
  assert.equal(coplanarCheck.ok, false);
  assert.equal(coplanarCheck.status, 'state_mismatch');
  assert.equal(coplanarCheck.reason, 'coplanar_borromean_forgery');
  assert(coplanarCheck.gramDet < 1e-12);

  const sharesValid = [
    { id: 'north-caller', secret: 'north-checkpoint-entropy-0001', vector: uA },
    { id: 'south-decoder', secret: 'south-checkpoint-entropy-0002', vector: uB },
    { id: 'seam-observer', secret: 'seam-checkpoint-entropy-0003', vector: uOrth }
  ];
  const sharesCoplanar = [
    { id: 'north-caller', secret: 'north-checkpoint-entropy-0001', vector: uA },
    { id: 'south-decoder', secret: 'south-checkpoint-entropy-0002', vector: uB },
    { id: 'seam-observer', secret: 'seam-checkpoint-entropy-0003', vector: uForge }
  ];

  // Vault quorum refuses coplanar 3-way forgery at seal time and at open time.
  assert.throws(
    () => sealBorromeanVaultQuorum({ secret_material: 'quorum-protected' }, sharesCoplanar, { epoch: 7 }),
    /state_mismatch:coplanar_borromean_forgery/
  );

  const payload = { policy_root: 'p2mr-quorum-root', threshold: '3-of-3-borromean' };
  const envelope = sealBorromeanVaultQuorum(payload, sharesValid, { epoch: 7 });
  assert.equal(envelope.arity, 3);
  assert.deepEqual(openBorromeanVaultQuorum(envelope, sharesValid, { expectedEpoch: 7 }), payload);

  assert.throws(
    () => openBorromeanVaultQuorum(envelope, sharesCoplanar, { expectedEpoch: 7 }),
    /state_mismatch:coplanar_borromean_forgery/
  );

  // Exhaustive 160/160 single-bit tamper rejection on the vault quorum's embedded Da'at-20 witness.
  const rawDaat = unb64(envelope.daat20);
  let vaultBitRejects = 0;
  for (let bit = 0; bit < 160; bit++) {
    const flipped = Buffer.from(rawDaat);
    flipped[bit >>> 3] ^= 1 << (bit & 7);
    assert.throws(
      () => openBorromeanVaultQuorum({ ...envelope, daat20: b64(flipped) }, sharesValid, { expectedEpoch: 7 }),
      /altered:/
    );
    vaultBitRejects++;
  }
  assert.equal(vaultBitRejects, 160);
});

test('Borromean delegation binding couples Z/2Z Mobius holonomy with 3-arity Da\'at-20 verification', () => {
  const scope = { actions: ['approve', 'audit'], resources: ['vault:quorum'], max_amount_cents: 0 };
  const triad = [
    { id: 'north', commitment: 'north-intent-spec-commitment-v1' },
    { id: 'south', commitment: 'south-wire-decoder-commitment-v1' },
    { id: 'seam', commitment: 'seam-physical-checkpoint-root-v1' }
  ];
  const oddCycle = [1, 1, 1, 1, -1];

  // Single-sheeted binding refuses odd w_1 = 1 Mobius loop without double-cover authorization.
  assert.throws(
    () => bindBorromeanDelegation({
      delegation_id: 'dlg-mobius-001',
      scope,
      audience: 'pricklypair',
      epoch: 9,
      triad,
      loop_edges: oddCycle,
      allow_double_cover: false
    }),
    /state_mismatch:mobius_w1_requires_double_cover/
  );

  // Double-cover enabled binding succeeds and records w_1 = 1 with 0.0 double-cover frustration.
  const bound = bindBorromeanDelegation({
    delegation_id: 'dlg-mobius-001',
    scope,
    audience: 'pricklypair',
    epoch: 9,
    triad,
    loop_edges: oddCycle,
    allow_double_cover: true
  });
  assert.equal(bound.arity, 3);
  assert.equal(bound.holonomy.w1, 1);
  assert.equal(bound.holonomy.double_cover_resolved, true);

  // Verifier refuses if double cover is disallowed, and accepts when double cover is enabled.
  const singleSheetVerify = verifyBorromeanDelegation(bound, {
    triad,
    allow_double_cover: false,
    expected_delegation_id: 'dlg-mobius-001',
    expected_epoch: 9
  });
  assert.equal(singleSheetVerify.ok, false);
  assert.equal(singleSheetVerify.reason, 'mobius_w1_requires_double_cover');

  const doubleCoverVerify = verifyBorromeanDelegation(bound, {
    triad,
    allow_double_cover: true,
    expected_delegation_id: 'dlg-mobius-001',
    expected_epoch: 9
  });
  assert.equal(doubleCoverVerify.ok, true);
  assert.equal(doubleCoverVerify.status, 'verified');
  assert.equal(doubleCoverVerify.w1, 1);

  // Exhaustive 160/160 single-bit tamper catch on the delegation Da'at-20 witness.
  const rawDaat = unb64(bound.daat20);
  let dlgRejects = 0;
  for (let bit = 0; bit < 160; bit++) {
    const flipped = Buffer.from(rawDaat);
    flipped[bit >>> 3] ^= 1 << (bit & 7);
    const res = verifyBorromeanDelegation(
      { ...bound, daat20: b64(flipped) },
      { triad, allow_double_cover: true, expected_delegation_id: 'dlg-mobius-001', expected_epoch: 9 }
    );
    assert.equal(res.ok, false);
    assert.equal(res.status, 'altered');
    dlgRejects++;
  }
  assert.equal(dlgRejects, 160);
});

test('src/server.mjs exposes live /api/delegation/verify-quorum for Z/2Z holonomy and Da\'at-20 Borromean quorums', async () => {
  const temp = mkdtempSync(join(tmpdir(), 'pricklypair-quorum-srv-'));
  const db = openStore(temp);
  initWorld(db, 'quorum verification world');
  const server = createWorker({ db, host: '127.0.0.1', port: 0 });
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  db.prepare('UPDATE worlds SET origin=?').run(origin);

  async function postJson(path, body) {
    const r = await fetch(origin + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    return { status: r.status, body: await r.json() };
  }

  try {
    const health = await (await fetch(origin + '/api/health')).json();
    assert.equal(health.name, 'pricklypair');
    assert.equal(health.borromean_quorum, true);

    const scope = { actions: ['deploy'], resources: ['prod/*'], max_amount_cents: 0 };
    const triad = [
      { id: 'auth-fido', commitment: 'fido-slot-01' },
      { id: 'auth-passkey', commitment: 'passkey-slot-02' },
      { id: 'auth-dice', commitment: 'dice-slot-03' }
    ];
    const oddCycle = [{ sign: 1 }, { sign: 1 }, { sign: 1 }, { sign: 1 }, { sign: -1 }];
    const bound = bindBorromeanDelegation({
      delegation_id: 'dlg-live-srv-01',
      scope,
      audience: 'pricklypair',
      epoch: 11,
      triad,
      loop_edges: oddCycle,
      allow_double_cover: true
    });

    // Valid double-cover quorum succeeds over HTTP 200
    const okRes = await postJson('/api/delegation/verify-quorum', {
      binding: bound,
      triad,
      allow_double_cover: true,
      expected_delegation_id: 'dlg-live-srv-01',
      expected_epoch: 11
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.body.ok, true);
    assert.equal(okRes.body.status, 'verified');
    assert.equal(okRes.body.w1, 1);

    // Negative control: w1=1 without double cover rejected fail-closed over HTTP 403
    const noCovRes = await postJson('/api/delegation/verify-quorum', {
      binding: bound,
      triad,
      allow_double_cover: false
    });
    assert.equal(noCovRes.status, 403);
    assert.equal(noCovRes.body.ok, false);
    assert.equal(noCovRes.body.status, 'state_mismatch');

    // Negative control: altered Da'at-20 witness bit rejected fail-closed over HTTP 403
    const alteredRaw = Buffer.from(unb64(bound.daat20));
    alteredRaw[0] ^= 0x01;
    const altRes = await postJson('/api/delegation/verify-quorum', {
      binding: { ...bound, daat20: b64(alteredRaw) },
      triad,
      allow_double_cover: true
    });
    assert.equal(altRes.status, 403);
    assert.equal(altRes.body.ok, false);
    assert.equal(altRes.body.status, 'altered');

    // Standalone loop_edges holonomy endpoint
    const evenLoop = await postJson('/api/delegation/verify-quorum', {
      loop_edges: [{ sign: 1 }, { sign: 1 }, { sign: 1 }]
    });
    assert.equal(evenLoop.status, 200);
    assert.equal(evenLoop.body.ok, true);
    assert.equal(evenLoop.body.w1, 0);
  } finally {
    await new Promise(resolve => server.close(resolve));
    db.close();
    rmSync(temp, { recursive: true, force: true });
  }
});

test('freestanding 0-import wasm32-simd128 pricklypair core passes selftest and fails closed when missing', async () => {
  const { loadPricklypairCoreWasm } = await import('../src/core_wasm.mjs');
  const core = loadPricklypairCoreWasm();
  assert.equal(core.backend, 'wasm');
  assert.equal(core.importCount, 0);
  const rep = core.selftest();
  assert.equal(rep.status, 'pass');
  assert.equal(rep.daat_tamper_refused, '160/160');

  const prev = process.env.PRICKLYPAIR_CORE_WASM_PATH;
  process.env.PRICKLYPAIR_CORE_WASM_PATH = '/nonexistent/pricklypair_core.wasm';
  try {
    assert.throws(() => loadPricklypairCoreWasm(), /fail-closed/i);
  } finally {
    if (prev === undefined) delete process.env.PRICKLYPAIR_CORE_WASM_PATH;
    else process.env.PRICKLYPAIR_CORE_WASM_PATH = prev;
  }
});
