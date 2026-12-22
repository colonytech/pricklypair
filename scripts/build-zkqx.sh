#!/bin/sh
# Rebuild the zkqx/1 wire codec from the pinned upstream C sources.
set -eu
cd "$(dirname "$0")/.."
if [ -z "${WASM_CC:-}" ] && [ -x /opt/homebrew/opt/llvm/bin/clang ]; then
  WASM_CC=/opt/homebrew/opt/llvm/bin/clang
fi
mkdir -p wasm
out=wasm/zkqx-phase.wasm
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
"${WASM_CC:-clang}" --target=wasm32 -O3 -std=c11 -Wall -Wextra -Werror \
  -mbulk-memory -ffreestanding -nostdlib -Wl,--no-entry -Wl,--strip-all \
  -Wl,--export=phase_encode -Wl,--export=phase_decode -Wl,--export=__heap_base \
  -Wl,--export-memory -Wl,-z,stack-size=8192 \
  -Wl,--initial-memory=65536 -Wl,--max-memory=65536 \
  vendor/zkqx/qbit.c vendor/zkqx/phase.c -o "$tmp"
node --input-type=module - "$tmp" <<'JS'
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
const code = readFileSync(process.argv[2]);
const module = new WebAssembly.Module(code);
assert.equal(WebAssembly.Module.imports(module).length, 0);
const { memory, __heap_base } = new WebAssembly.Instance(module).exports;
assert.equal(memory.buffer.byteLength, 65536);
assert.ok(__heap_base.value + 32768 + 16 <= memory.buffer.byteLength);
console.log('zkqx/1 phase codec:', code.length, 'bytes, 1 fixed page, 0 imports');
JS
chmod 644 "$tmp"
mv "$tmp" "$out"
