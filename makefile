CC       ?= cc
WASM_CC  ?= $(shell [ -x /opt/homebrew/opt/llvm/bin/clang ] && echo /opt/homebrew/opt/llvm/bin/clang || echo clang)
CFLAGS   := -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off
WFLAGS   := --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib -ffp-contract=off -Wall -Wextra -Werror

.PHONY: all native wasm test clean zkqx-interop

all: native wasm

native: bin/pricklypair_core

bin/pricklypair_core: src/pricklypair_core.c src/pricklypair_core.h
	@mkdir -p bin
	$(CC) $(CFLAGS) -DPRICKLYPAIR_NATIVE_MAIN src/pricklypair_core.c -o bin/pricklypair_core.tmp && mv -f bin/pricklypair_core.tmp bin/pricklypair_core

wasm: wasm/pricklypair_core.wasm wasm/zkqx-phase.wasm

wasm/zkqx-phase.wasm: vendor/zkqx/qbit.c vendor/zkqx/qbit.h vendor/zkqx/phase.c scripts/build-zkqx.sh
	WASM_CC="$(WASM_CC)" sh scripts/build-zkqx.sh

zkqx-interop: wasm/zkqx-phase.wasm
	node test/zkqx-interop.mjs "$(ZKQX_ROOT)"

wasm/pricklypair_core.wasm: src/pricklypair_core.c src/pricklypair_core.h
	@mkdir -p wasm
	$(WASM_CC) $(WFLAGS) -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/pricklypair_core.c -o wasm/pricklypair_core.wasm.tmp && mv -f wasm/pricklypair_core.wasm.tmp wasm/pricklypair_core.wasm
	@chmod 644 wasm/pricklypair_core.wasm

test: native wasm
	@echo "=== checking -O0 == -O3 == wasm32-simd128 bit-exact parity ==="
	@$(CC) -O0 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPRICKLYPAIR_NATIVE_MAIN src/pricklypair_core.c -o /tmp/pp_core_o0_check
	@O0=$$(/tmp/pp_core_o0_check verify); \
	 O3=$$(./bin/pricklypair_core verify); \
	 WASM=$$(node -e 'import("./src/core_wasm.mjs").then(m=>{const r=m.loadPricklypairCoreWasm().selftest();console.log(r.status+" "+r.selftest_hash);})'); \
	 rm -f /tmp/pp_core_o0_check; \
	 test "$$O0" = "$$O3" || (echo "o0 != o3"; exit 1); \
	 O3_HASH=$$(printf '%s' "$$O3" | node -e 'const fs=require("fs");const o=JSON.parse(fs.readFileSync(0,"utf8"));console.log(o.status+" "+o.selftest_hash);'); \
	 test "$$O3_HASH" = "$$WASM" || (echo "native != wasm: $$O3_HASH vs $$WASM"; exit 1); \
	 echo "parity pass: $$WASM"
	@npm test

clean:
	rm -f bin/pricklypair_core

.PHONY: laws
laws: laws/mandate_cavity.c laws/mandate_cavity.inc
	@set -eu; d=$$(mktemp -d); trap 'rm -rf "$$d"' EXIT; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O3 -Ilaws laws/mandate_cavity.c -o "$$d/o3" -lm; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O0 -Ilaws laws/mandate_cavity.c -o "$$d/o0" -lm; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O2 -DGLEAN_TRUE -Ilaws laws/mandate_cavity.c -o "$$d/true" -lm; \
	 O3=$$("$$d/o3"); O0=$$("$$d/o0"); TR=$$("$$d/true" 2>"$$d/w.txt"); \
	 test "$$O3" = "$$O0" && test "$$O3" = "$$TR"; \
	 grep -Eq '^[0-9]+ numbers were asked for and 0 of them were wrong$$' "$$d/w.txt"; \
	 echo "$$O3"
