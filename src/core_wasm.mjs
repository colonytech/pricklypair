// fail-closed freestanding 0-import wasm32-simd128 core loader for pricklypair (zero js fallback)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WASM_PATH = path.resolve(HERE, '..', 'wasm', 'pricklypair_core.wasm');

const REQUIRED_EXPORTS = [
  'memory',
  'pp_jacobi_min_eigenvalue',
  'pp_loop_holonomy',
  'pp_daat20_seal',
  'pp_daat20_verify',
  'pp_borromean_eval',
  'pp_mandate_create',
  'pp_mandate_approve',
  'pp_mandate_consume',
  'pp_mandate_revoke',
  'pp_domain_merkle_root',
  'pp_selftest',
];

let cachedCore = null;

function resolveWasmPath() {
  return process.env.PRICKLYPAIR_CORE_WASM_PATH || DEFAULT_WASM_PATH;
}

export function loadPricklypairCoreWasm() {
  if (cachedCore && !process.env.PRICKLYPAIR_CORE_WASM_PATH) return cachedCore;
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`pricklypair_core.wasm missing at ${wasmPath} (fail-closed, zero js fallback)`);
  }
  const bytes = fs.readFileSync(wasmPath);
  if (!bytes || bytes.byteLength === 0) {
    throw new Error(`pricklypair_core.wasm empty at ${wasmPath} (fail-closed)`);
  }
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`pricklypair_core.wasm must have strictly 0 imports, found ${imports.length}`);
  }
  const inst = new WebAssembly.Instance(mod, {});
  const ex = inst.exports;
  for (const sym of REQUIRED_EXPORTS) {
    if (ex[sym] === undefined) {
      throw new Error(`pricklypair_core.wasm missing required export ${sym} (fail-closed)`);
    }
  }
  const mem = ex.memory;
  if (!(mem instanceof WebAssembly.Memory)) {
    throw new Error('pricklypair_core.wasm missing linear memory export');
  }
  const triadMaxDim = ex.pp_triad_max_dim() >>> 0;
  const holoPtr = ex.pp_holonomy_res_ptr() >>> 0;
  const borroPtr = ex.pp_borromean_res_ptr() >>> 0;
  const sha256MaxBytes = ex.pp_sha256_max_bytes() >>> 0;
  const mandateCapacity = ex.pp_mandate_capacity() >>> 0;
  const mandateIoPtr = ex.pp_mandate_io_ptr() >>> 0;
  const merkleMaxChildren = ex.pp_merkle_max_children() >>> 0;
  const merkleIoPtr = ex.pp_merkle_io_ptr() >>> 0;
  const merkleChildrenPtr = ex.pp_merkle_children_ptr() >>> 0;

  const core = {
    backend: 'wasm',
    importCount: 0,
    wasmBytes: bytes.byteLength,
    ex,
    memory: mem,
    triadMaxDim,
    sha256MaxBytes,
    mandateCapacity,
    mandateIoPtr,
    merkleMaxChildren,
    merkleIoPtr,
    merkleChildrenPtr,
    matView: new Float64Array(mem.buffer, ex.pp_mat_ptr() >>> 0, 32 * 32),
    jacobiOutView: new Float64Array(mem.buffer, ex.pp_jacobi_out_ptr() >>> 0, 2),
    edgeSignsView: new Int32Array(mem.buffer, ex.pp_edge_signs_ptr() >>> 0, 16),
    edgeWeightsView: new Float64Array(mem.buffer, ex.pp_edge_weights_ptr() >>> 0, 16),
    daatView: new Uint8Array(mem.buffer, ex.pp_daat_ptr() >>> 0, 20),
    raw64View: new Uint8Array(mem.buffer, ex.pp_raw64_ptr() >>> 0, 64),
    triadAView: new Float64Array(mem.buffer, ex.pp_triad_a_ptr() >>> 0, triadMaxDim),
    triadBView: new Float64Array(mem.buffer, ex.pp_triad_b_ptr() >>> 0, triadMaxDim),
    triadCView: new Float64Array(mem.buffer, ex.pp_triad_c_ptr() >>> 0, triadMaxDim),
    sha256InView: new Uint8Array(mem.buffer, ex.pp_sha256_in_ptr() >>> 0, sha256MaxBytes),
    sha256OutView: new Uint8Array(mem.buffer, ex.pp_sha256_out_ptr() >>> 0, 32),
    mandateIoView: new Uint8Array(mem.buffer, mandateIoPtr, 280),
    merkleIoView: new Uint8Array(mem.buffer, merkleIoPtr, 104),
    merkleChildrenView: new Uint8Array(mem.buffer, merkleChildrenPtr, merkleMaxChildren * 72),
    readHolonomyResult() {
      const dv = new DataView(mem.buffer, holoPtr, 56);
      return {
        statusCode: dv.getInt32(0, true),
        cycleLength: dv.getUint32(4, true),
        w1: dv.getUint32(8, true),
        opposingLinks: dv.getUint32(12, true),
        singleSheetConsistent: dv.getUint32(16, true) === 1,
        doubleCoverResolved: dv.getUint32(20, true) === 1,
        requiresDoubleCover: dv.getUint32(24, true) === 1,
        lambdaOrient: dv.getFloat64(32, true),
        lambdaDoubleCover: dv.getFloat64(40, true),
        eigenResidual: dv.getFloat64(48, true),
      };
    },
    readBorromeanResult() {
      const dv = new DataView(mem.buffer, borroPtr, 56);
      return {
        statusCode: dv.getInt32(0, true),
        pairwiseOk: dv.getUint32(4, true) === 1,
        borromeanOk: dv.getUint32(8, true) === 1,
        cosines: [dv.getFloat64(16, true), dv.getFloat64(24, true), dv.getFloat64(32, true)],
        maxCos2: dv.getFloat64(40, true),
        gramDet: dv.getFloat64(48, true),
      };
    },
    selftest() {
      const ptr = ex.pp_selftest() >>> 0;
      const dv = new DataView(mem.buffer, ptr, 48);
      return {
        status: dv.getUint32(0, true) === 1 ? 'pass' : 'fail',
        holonomy_errors: dv.getUint32(4, true),
        borromean_errors: dv.getUint32(8, true),
        daat_errors: dv.getUint32(12, true),
        daat_tamper_refused: `${dv.getUint32(16, true)}/${dv.getUint32(20, true)}`,
        selftest_hash: '0x' + (dv.getUint32(24, true) >>> 0).toString(16).padStart(8, '0'),
        resident_slab_bytes: dv.getUint32(28, true),
        mandate_errors: dv.getUint32(32, true),
        merkle_errors: dv.getUint32(36, true),
        merkle_tamper_refused: `${dv.getUint32(40, true)}/${dv.getUint32(44, true)}`,
      };
    },
  };
  if (!process.env.PRICKLYPAIR_CORE_WASM_PATH) cachedCore = core;
  return core;
}
