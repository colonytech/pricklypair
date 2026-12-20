import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPricklypairCoreWasm } from '../src/core_wasm.mjs';
import {
  sha256Hex,
  merkleLeaf,
  merkleSubtree,
  computeDomainMerkleRoot,
  verifyDomainMerkleRoot,
  resetMandateTable,
  createMandate,
  approveMandate,
  consumeMandate,
  revokeMandate,
  rejectMandate,
  inspectMandate,
} from '../src/mandate_merkle.mjs';

test('freestanding 0-import wasm sha-256 matches fips 180-4 test vectors', () => {
  assert.equal(
    sha256Hex(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  );
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
});

test('canonical domain_merkle root is permutation-invariant, rejects duplicates, and refuses 256/256 single-bit tamper', () => {
  const leafA = merkleLeaf('src/core.c', sha256Hex('core-c-v1'));
  const leafB = merkleLeaf('src/core.h', sha256Hex('core-h-v1'));
  const leafC = merkleLeaf('proofs/mandate_merkle.lean', sha256Hex('lean-v1'));

  const sub1 = computeDomainMerkleRoot({
    domain: 'authority',
    scope: 'subtree:native',
    children: [leafA, leafB],
  });
  assert.equal(sub1.ok, true);
  assert.equal(sub1.status, 'verified');
  assert.match(sub1.root_sha256, /^[0-9a-f]{64}$/);

  // all 6 permutations of 3 children yield bit-exact identical canonical root
  const items = [
    merkleSubtree('subtree:native', sub1),
    leafC,
    merkleLeaf('lock/architecture', sha256Hex('lock-v1')),
  ];
  const perms = [
    [0, 1, 2], [0, 2, 1], [1, 0, 2],
    [1, 2, 0], [2, 0, 1], [2, 1, 0],
  ];
  const roots = perms.map((order) => {
    const res = computeDomainMerkleRoot({
      domain: 'authority',
      scope: 'task:release',
      children: order.map((idx) => items[idx]),
    });
    assert.equal(res.ok, true);
    return res.root_sha256;
  });
  for (const r of roots) {
    assert.equal(r, roots[0]);
  }
  const canonicalRoot = roots[0];

  // kind separation: swapping subtree to leaf with identical digest changes root
  const kindSwapped = computeDomainMerkleRoot({
    domain: 'authority',
    scope: 'task:release',
    children: [
      merkleLeaf('subtree:native', sub1.root_sha256),
      leafC,
      merkleLeaf('lock/architecture', sha256Hex('lock-v1')),
    ],
  });
  assert.equal(kindSwapped.ok, true);
  assert.notEqual(kindSwapped.root_sha256, canonicalRoot);

  // duplicate namespace refused fail-closed
  const dup = computeDomainMerkleRoot({
    domain: 'authority',
    scope: 'task:release',
    children: [leafA, merkleLeaf('src/core.c', sha256Hex('other-content'))],
  });
  assert.equal(dup.ok, false);
  assert.equal(dup.status, 'state_mismatch');
  assert.equal(dup.reason, 'duplicate_namespace');

  // empty child list refused fail-closed
  const empty = computeDomainMerkleRoot({
    domain: 'authority',
    scope: 'task:release',
    children: [],
  });
  assert.equal(empty.ok, false);
  assert.equal(empty.reason, 'empty_or_overflow');

  // exhaustive 256/256 single-bit tamper detection across subtree digest
  const origDigest = Uint8Array.from(items[0].digest);
  let tamperedDetected = 0;
  for (let bit = 0; bit < 256; bit++) {
    const mutated = Uint8Array.from(origDigest);
    mutated[bit >>> 3] ^= 1 << (bit & 7);
    const check = verifyDomainMerkleRoot({
      domain: 'authority',
      scope: 'task:release',
      children: [
        merkleSubtree('subtree:native', mutated),
        leafC,
        merkleLeaf('lock/architecture', sha256Hex('lock-v1')),
      ],
      expectedRoot: canonicalRoot,
    });
    assert.equal(check.ok, false);
    assert.equal(check.status, 'altered');
    assert.equal(check.reason, 'domain_merkle_root_mismatch');
    tamperedDetected++;
  }
  assert.equal(tamperedDetected, 256);
});

test('single-use task_scoped mandate enforces approval, single-use consume, replay refusal, target drift, cross-task refusal, and revocation', () => {
  resetMandateTable();

  const targetTree = computeDomainMerkleRoot({
    domain: 'authority',
    scope: 'target:workspace',
    children: [
      merkleLeaf('src/pricklypair_core.c', sha256Hex('core-c-rev-1')),
      merkleLeaf('src/pricklypair_core.h', sha256Hex('core-h-rev-1')),
    ],
  });
  assert.equal(targetTree.ok, true);

  const driftedTree = computeDomainMerkleRoot({
    domain: 'authority',
    scope: 'target:workspace',
    children: [
      merkleLeaf('src/pricklypair_core.c', sha256Hex('core-c-rev-2-tampered')),
      merkleLeaf('src/pricklypair_core.h', sha256Hex('core-h-rev-1')),
    ],
  });
  assert.equal(driftedTree.ok, true);
  assert.notEqual(driftedTree.root_sha256, targetTree.root_sha256);

  const binding = {
    slot: 0,
    taskId: 'task:release-001',
    goalChain: sha256Hex('goal-chain:release-001'),
    targetRoot: targetTree.root_sha256,
    proposalBinding: sha256Hex('proposal:write-core-rev-1'),
    stateBaseRev: 42n,
  };

  // 1. create pending mandate
  const created = createMandate(binding);
  assert.equal(created.ok, true);
  assert.equal(created.state, 'pending');
  assert.equal(created.seq, 1n);
  assert.equal(created.cavity_gen, 1n);
  assert.match(created.record_sha256, /^[0-9a-f]{64}$/);
  const mandateId = created.mandate_id;

  // active pending slot refuses overwrite
  const clobber = createMandate(binding);
  assert.equal(clobber.ok, false);
  assert.equal(clobber.reason, 'invalid_state');

  // 2. approval bypass refused while pending
  const bypass = consumeMandate({ ...binding, mandateId });
  assert.equal(bypass.ok, false);
  assert.equal(bypass.status, 'state_mismatch');
  assert.equal(bypass.reason, 'approval_bypass');

  // 3. approve under exact cryptographic bindings
  const approved = approveMandate({
    ...binding,
    mandateId,
    approverId: 'checkpoint:fido-owner',
    assertion: sha256Hex('webauthn-assertion-001'),
  });
  assert.equal(approved.ok, true);
  assert.equal(approved.state, 'approved');
  assert.equal(approved.seq, 2n);
  assert.equal(approved.cavity_gen, 2n);
  assert.notEqual(approved.record_sha256, created.record_sha256);

  // 4. target drift refused (different domain_merkle subtree root)
  const driftRes = consumeMandate({
    ...binding,
    mandateId,
    targetRoot: driftedTree.root_sha256,
  });
  assert.equal(driftRes.ok, false);
  assert.equal(driftRes.status, 'state_mismatch');
  assert.equal(driftRes.reason, 'target_drift');

  // 5. cross-task grant reuse refused (both taskId and goalChain drift)
  const crossTask = consumeMandate({
    ...binding,
    mandateId,
    taskId: 'task:other-999',
  });
  assert.equal(crossTask.ok, false);
  assert.equal(crossTask.reason, 'cross_task_reuse');

  const crossGoal = consumeMandate({
    ...binding,
    mandateId,
    goalChain: sha256Hex('goal-chain:other-999'),
  });
  assert.equal(crossGoal.ok, false);
  assert.equal(crossGoal.reason, 'cross_task_reuse');

  // 6. proposal binding drift and state_base_rev drift refused
  const propDrift = consumeMandate({
    ...binding,
    mandateId,
    proposalBinding: sha256Hex('proposal:other-action'),
  });
  assert.equal(propDrift.ok, false);
  assert.equal(propDrift.reason, 'proposal_drift');

  const revDrift = consumeMandate({
    ...binding,
    mandateId,
    stateBaseRev: 43n,
  });
  assert.equal(revDrift.ok, false);
  assert.equal(revDrift.reason, 'state_base_rev_drift');

  // 7. single-use consume succeeds with exact matching bindings
  const consumed = consumeMandate({ ...binding, mandateId });
  assert.equal(consumed.ok, true);
  assert.equal(consumed.state, 'consumed');
  assert.equal(consumed.seq, 3n);
  assert.equal(consumed.cavity_gen, 3n);

  // 8. grant replay unconditionally refused
  const replay = consumeMandate({ ...binding, mandateId });
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, 'replay_refused');

  const reApprove = approveMandate({
    ...binding,
    mandateId,
    approverId: 'checkpoint:fido-owner',
    assertion: sha256Hex('webauthn-assertion-002'),
  });
  assert.equal(reApprove.ok, false);
  assert.equal(reApprove.reason, 'replay_refused');

  const reRevoke = revokeMandate({ slot: 0, mandateId });
  assert.equal(reRevoke.ok, false);
  assert.equal(reRevoke.reason, 'replay_refused');

  // 9. terminal slot can host a strictly newer mandate_id while rejecting stale id replay
  const fresh = createMandate(binding);
  assert.equal(fresh.ok, true);
  assert(fresh.mandate_id > mandateId);
  const staleReplay = consumeMandate({ ...binding, mandateId });
  assert.equal(staleReplay.ok, false);
  assert.equal(staleReplay.reason, 'mandate_id_mismatch');

  // 10. revoke terminal state refuses consume
  const appFresh = approveMandate({
    ...binding,
    mandateId: fresh.mandate_id,
    approverId: 'checkpoint:fido-owner',
    assertion: sha256Hex('webauthn-assertion-003'),
  });
  assert.equal(appFresh.ok, true);
  const revoked = revokeMandate({ slot: 0, mandateId: fresh.mandate_id });
  assert.equal(revoked.ok, true);
  assert.equal(revoked.state, 'revoked');
  const useRevoked = consumeMandate({ ...binding, mandateId: fresh.mandate_id });
  assert.equal(useRevoked.ok, false);
  assert.equal(useRevoked.reason, 'revoked_mandate');

  // 11. reject terminal state refuses consume
  const c2 = createMandate({ ...binding, slot: 1 });
  assert.equal(c2.ok, true);
  const rej = rejectMandate({ ...binding, slot: 1, mandateId: c2.mandate_id });
  assert.equal(rej.ok, true);
  assert.equal(rej.state, 'rejected');
  const useRej = consumeMandate({ ...binding, slot: 1, mandateId: c2.mandate_id });
  assert.equal(useRej.ok, false);
  assert.equal(useRej.reason, 'rejected_mandate');

  // inspect reports exact terminal state
  const insp = inspectMandate(1);
  assert.equal(insp.ok, true);
  assert.equal(insp.state, 'rejected');
  assert.equal(insp.mandate_id, c2.mandate_id);

  resetMandateTable();
});

test('wasm core selftest reports zero mandate and merkle errors with 256/256 merkle tamper refusal', () => {
  const core = loadPricklypairCoreWasm();
  assert.equal(core.importCount, 0);
  const rep = core.selftest();
  assert.equal(rep.status, 'pass');
  assert.equal(rep.holonomy_errors, 0);
  assert.equal(rep.borromean_errors, 0);
  assert.equal(rep.daat_errors, 0);
  assert.equal(rep.daat_tamper_refused, '160/160');
  assert.equal(rep.mandate_errors, 0);
  assert.equal(rep.merkle_errors, 0);
  assert.equal(rep.merkle_tamper_refused, '256/256');
});
