// zero-dependency esm wrappers over pricklypair's freestanding 0-import wasm32-simd128
// single-use task_scoped cryptographic mandate state machine and canonical domain_merkle engine.
import { loadPricklypairCoreWasm } from './core_wasm.mjs';

const TEXT_ENCODER = new TextEncoder();
const HEX64_RE = /^[0-9a-f]{64}$/;

export const MANDATE_STATES = Object.freeze({
  empty: 0,
  pending: 1,
  approved: 2,
  consumed: 3,
  rejected: 4,
  revoked: 5,
});

export const MANDATE_STATE_NAMES = Object.freeze([
  'empty',
  'pending',
  'approved',
  'consumed',
  'rejected',
  'revoked',
]);

export const MERKLE_CHILD_KINDS = Object.freeze({
  leaf: 1,
  subtree: 2,
});

const MANDATE_REASONS = Object.freeze({
  0: 'ok',
  [-1]: 'invalid_slot',
  [-2]: 'invalid_state',
  [-3]: 'approval_bypass',
  [-4]: 'replay_refused',
  [-5]: 'target_drift',
  [-6]: 'cross_task_reuse',
  [-7]: 'proposal_drift',
  [-8]: 'state_base_rev_drift',
  [-9]: 'revoked_mandate',
  [-10]: 'rejected_mandate',
  [-11]: 'zero_digest',
  [-12]: 'record_integrity_mismatch',
  [-13]: 'mandate_id_mismatch',
});

const MERKLE_REASONS = Object.freeze({
  0: 'ok',
  [-1]: 'empty_or_overflow',
  [-2]: 'invalid_child_kind',
  [-3]: 'zero_digest',
  [-4]: 'duplicate_namespace',
});

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes32(hex) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function ctEqualBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function sha256Bytes(input) {
  const core = loadPricklypairCoreWasm();
  const raw = input instanceof Uint8Array
    ? input
    : typeof input === 'string'
      ? TEXT_ENCODER.encode(input)
      : null;
  if (!raw || raw.byteLength > core.sha256MaxBytes) {
    throw new Error('nonconforming_peer:sha256_input_invalid');
  }
  core.sha256InView.set(raw, 0);
  if (core.ex.pp_sha256_hash(raw.byteLength) !== 0) {
    throw new Error('nonconforming_peer:sha256_hash_failed');
  }
  return Uint8Array.from(core.sha256OutView);
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

function normalizeDigest32(value, label) {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== 32) {
      throw new Error(`nonconforming_peer:${label}_length_mismatch`);
    }
    return value;
  }
  if (typeof value === 'string') {
    if (value.length === 0) {
      throw new Error(`nonconforming_peer:${label}_empty`);
    }
    if (HEX64_RE.test(value)) {
      return hexToBytes32(value);
    }
    return sha256Bytes(value);
  }
  throw new Error(`nonconforming_peer:${label}_invalid`);
}

function normalizeUint64(value, label) {
  if (typeof value === 'bigint') {
    if (value < 0n || value > 0xffffffffffffffffn) {
      throw new Error(`nonconforming_peer:${label}_range_invalid`);
    }
    return value;
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  throw new Error(`nonconforming_peer:${label}_invalid`);
}

function normalizeSlot(slot, capacity) {
  if (!Number.isInteger(slot) || slot < 0 || slot >= capacity) {
    throw new Error('nonconforming_peer:mandate_slot_invalid');
  }
  return slot >>> 0;
}

export function merkleLeaf(namespace, contentDigest) {
  if (typeof namespace !== 'string' || namespace.trim().length === 0) {
    throw new Error('nonconforming_peer:merkle_leaf_namespace_invalid');
  }
  return {
    namespace,
    kind: 'leaf',
    digest: normalizeDigest32(contentDigest, 'merkle_leaf_digest'),
  };
}

export function merkleSubtree(namespace, subtreeRoot) {
  if (typeof namespace !== 'string' || namespace.trim().length === 0) {
    throw new Error('nonconforming_peer:merkle_subtree_namespace_invalid');
  }
  const raw = subtreeRoot && typeof subtreeRoot === 'object' && !(subtreeRoot instanceof Uint8Array)
    ? subtreeRoot.root_sha256
    : subtreeRoot;
  return {
    namespace,
    kind: 'subtree',
    digest: normalizeDigest32(raw, 'merkle_subtree_digest'),
  };
}

export function computeDomainMerkleRoot({ domain, scope, children } = {}) {
  const core = loadPricklypairCoreWasm();
  if (typeof domain !== 'string' || domain.trim().length === 0 ||
      typeof scope !== 'string' || scope.trim().length === 0 ||
      !Array.isArray(children)) {
    return {
      ok: false,
      status: 'nonconforming_peer',
      reason: 'invalid_domain_merkle_request',
      status_code: -1,
      child_count: 0,
      root_sha256: null,
    };
  }
  if (children.length === 0 || children.length > core.merkleMaxChildren) {
    return {
      ok: false,
      status: 'state_mismatch',
      reason: 'empty_or_overflow',
      status_code: -1,
      child_count: children.length,
      root_sha256: null,
    };
  }

  const domainDigest = normalizeDigest32(domain, 'merkle_domain');
  const scopeDigest = normalizeDigest32(scope, 'merkle_scope');
  core.merkleIoView.fill(0);
  core.merkleIoView.set(domainDigest, 0);
  core.merkleIoView.set(scopeDigest, 32);

  const dv = new DataView(core.memory.buffer, core.merkleChildrenPtr, core.merkleMaxChildren * 72);
  for (let i = 0; i < children.length; i++) {
    const ch = children[i];
    if (!ch || typeof ch !== 'object') {
      return {
        ok: false,
        status: 'nonconforming_peer',
        reason: 'invalid_child_entry',
        status_code: -2,
        child_count: 0,
        root_sha256: null,
      };
    }
    const kindCode = ch.kind === 'leaf' || ch.kind === MERKLE_CHILD_KINDS.leaf
      ? MERKLE_CHILD_KINDS.leaf
      : ch.kind === 'subtree' || ch.kind === MERKLE_CHILD_KINDS.subtree
        ? MERKLE_CHILD_KINDS.subtree
        : 0;
    const nsBytes = ch.namespaceHash instanceof Uint8Array
      ? normalizeDigest32(ch.namespaceHash, 'merkle_child_namespace')
      : normalizeDigest32(ch.namespace, 'merkle_child_namespace');
    const rootBytes = normalizeDigest32(ch.digest ?? ch.root_sha256, 'merkle_child_root');
    const base = i * 72;
    core.merkleChildrenView.set(nsBytes, base);
    core.merkleChildrenView.set(rootBytes, base + 32);
    dv.setUint32(base + 64, kindCode, true);
    dv.setUint32(base + 68, 0, true);
  }

  const rc = core.ex.pp_domain_merkle_root(children.length);
  if (rc !== 0) {
    return {
      ok: false,
      status: 'state_mismatch',
      reason: MERKLE_REASONS[rc] || 'domain_merkle_failed',
      status_code: rc,
      child_count: 0,
      root_sha256: null,
    };
  }
  const rootBytes = core.merkleIoView.subarray(64, 96);
  return {
    ok: true,
    status: 'verified',
    reason: 'ok',
    status_code: 0,
    domain,
    scope,
    child_count: children.length,
    root_sha256: bytesToHex(rootBytes),
  };
}

export function verifyDomainMerkleRoot({ domain, scope, children, expectedRoot } = {}) {
  const expectedBytes = normalizeDigest32(expectedRoot, 'expected_root');
  const computed = computeDomainMerkleRoot({ domain, scope, children });
  if (!computed.ok) return computed;
  const computedBytes = hexToBytes32(computed.root_sha256);
  if (!ctEqualBytes(computedBytes, expectedBytes)) {
    return {
      ok: false,
      status: 'altered',
      reason: 'domain_merkle_root_mismatch',
      status_code: -5,
      domain,
      scope,
      child_count: computed.child_count,
      computed_root_sha256: computed.root_sha256,
      expected_root_sha256: bytesToHex(expectedBytes),
    };
  }
  return computed;
}

function writeMandateIo(core, {
  mandateId = 0n,
  stateBaseRev = 0n,
  taskId = null,
  goalChain = null,
  targetRoot = null,
  proposalBinding = null,
  approverId = null,
  assertion = null,
}) {
  core.mandateIoView.fill(0);
  const dv = new DataView(core.memory.buffer, core.mandateIoPtr, 280);
  dv.setBigUint64(0, normalizeUint64(mandateId, 'mandate_id'), true);
  dv.setBigUint64(8, normalizeUint64(stateBaseRev, 'state_base_rev'), true);
  if (taskId !== null) core.mandateIoView.set(normalizeDigest32(taskId, 'task_id'), 16);
  if (goalChain !== null) core.mandateIoView.set(normalizeDigest32(goalChain, 'goal_chain'), 48);
  if (targetRoot !== null) core.mandateIoView.set(normalizeDigest32(targetRoot, 'target_root'), 80);
  if (proposalBinding !== null) core.mandateIoView.set(normalizeDigest32(proposalBinding, 'proposal_binding'), 112);
  if (approverId !== null) core.mandateIoView.set(normalizeDigest32(approverId, 'approver_id'), 144);
  if (assertion !== null) core.mandateIoView.set(normalizeDigest32(assertion, 'assertion'), 176);
}

function readMandateResult(core, rc, slot) {
  const reason = MANDATE_REASONS[rc] || 'mandate_error';
  if (rc !== 0) {
    return {
      ok: false,
      status: rc === -12 ? 'altered' : 'state_mismatch',
      reason,
      status_code: rc,
      slot,
    };
  }
  const dv = new DataView(core.memory.buffer, core.mandateIoPtr, 280);
  const stateCode = dv.getUint32(240, true);
  return {
    ok: true,
    status: 'verified',
    reason: 'ok',
    status_code: 0,
    slot: dv.getUint32(244, true),
    mandate_id: dv.getBigUint64(0, true),
    state_code: stateCode,
    state: MANDATE_STATE_NAMES[stateCode] || 'unknown',
    seq: dv.getBigUint64(248, true),
    record_sha256: bytesToHex(core.mandateIoView.subarray(208, 240)),
    cavity_carrier: [
      dv.getUint32(256, true),
      dv.getUint32(260, true),
      dv.getUint32(264, true),
      dv.getUint32(268, true),
    ],
    cavity_gen: dv.getBigUint64(272, true),
  };
}

export function resetMandateTable() {
  const core = loadPricklypairCoreWasm();
  core.ex.pp_mandate_reset_table();
}

export function createMandate({
  slot = 0,
  taskId,
  goalChain,
  targetRoot,
  proposalBinding,
  stateBaseRev = 0n,
} = {}) {
  const core = loadPricklypairCoreWasm();
  const slotIdx = normalizeSlot(slot, core.mandateCapacity);
  writeMandateIo(core, {
    mandateId: 0n,
    stateBaseRev,
    taskId,
    goalChain,
    targetRoot,
    proposalBinding,
  });
  const rc = core.ex.pp_mandate_create(slotIdx);
  return readMandateResult(core, rc, slotIdx);
}

export function approveMandate({
  slot = 0,
  mandateId,
  taskId,
  goalChain,
  targetRoot,
  proposalBinding,
  stateBaseRev = 0n,
  approverId,
  assertion,
} = {}) {
  const core = loadPricklypairCoreWasm();
  const slotIdx = normalizeSlot(slot, core.mandateCapacity);
  writeMandateIo(core, {
    mandateId,
    stateBaseRev,
    taskId,
    goalChain,
    targetRoot,
    proposalBinding,
    approverId,
    assertion,
  });
  const rc = core.ex.pp_mandate_approve(slotIdx);
  return readMandateResult(core, rc, slotIdx);
}

export function consumeMandate({
  slot = 0,
  mandateId,
  taskId,
  goalChain,
  targetRoot,
  proposalBinding,
  stateBaseRev = 0n,
} = {}) {
  const core = loadPricklypairCoreWasm();
  const slotIdx = normalizeSlot(slot, core.mandateCapacity);
  writeMandateIo(core, {
    mandateId,
    stateBaseRev,
    taskId,
    goalChain,
    targetRoot,
    proposalBinding,
  });
  const rc = core.ex.pp_mandate_consume(slotIdx);
  return readMandateResult(core, rc, slotIdx);
}

export function revokeMandate({ slot = 0, mandateId } = {}) {
  const core = loadPricklypairCoreWasm();
  const slotIdx = normalizeSlot(slot, core.mandateCapacity);
  writeMandateIo(core, { mandateId });
  const rc = core.ex.pp_mandate_revoke(slotIdx);
  return readMandateResult(core, rc, slotIdx);
}

export function rejectMandate({
  slot = 0,
  mandateId,
  taskId,
  goalChain,
  targetRoot,
  proposalBinding,
  stateBaseRev = 0n,
} = {}) {
  const core = loadPricklypairCoreWasm();
  const slotIdx = normalizeSlot(slot, core.mandateCapacity);
  writeMandateIo(core, {
    mandateId,
    stateBaseRev,
    taskId,
    goalChain,
    targetRoot,
    proposalBinding,
  });
  const rc = core.ex.pp_mandate_reject(slotIdx);
  return readMandateResult(core, rc, slotIdx);
}

export function inspectMandate(slot = 0) {
  const core = loadPricklypairCoreWasm();
  const slotIdx = normalizeSlot(slot, core.mandateCapacity);
  const rc = core.ex.pp_mandate_inspect(slotIdx);
  return readMandateResult(core, rc, slotIdx);
}
