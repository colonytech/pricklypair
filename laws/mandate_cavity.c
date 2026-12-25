#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "mandate_cavity.inc"
#include "../src/pricklypair_core.c"

static uint64_t fnv64(uint64_t h, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    return h;
}

int main(void) {
    memset(&g_cavity, 0, sizeof(g_cavity));
    pp_cavity w;
    memset(&w, 0, sizeof(w));
    const pp_cavity init_snap = w;

    uint64_t digest = 1469598103934665603ULL;
    uint32_t deltas[64][4];
    uint64_t rng = UINT64_C(0x505249434b4c5950);

    for (int i = 0; i < 64; i++) {
        for (int k = 0; k < 4; k++) {
            rng = pp_arx_mix64(rng, (uint64_t)(i * 4 + k));
            deltas[i][k] = (uint32_t)rng;
        }
        uint64_t out_gen = 0;
        apply_cavity_mandate_step(deltas[i], &out_gen);
        mandate_step(&w, deltas[i][0], deltas[i][1], deltas[i][2], deltas[i][3]);
        if (w.gen[0] != out_gen || w.gen[1] != g_cavity.light_gen || w.gen[2] != g_cavity.shell_gen) return 1;
        for (int k = 0; k < 4; k++) {
            if (w.particle[k] != g_cavity.particle[k] ||
                w.n2_overlay[k] != g_cavity.n2_overlay[k] ||
                w.shell_cell[k] != g_cavity.shell_cell[k]) return 2;
        }
        digest = fnv64(digest, ((uint64_t)w.particle[0] << 32) | w.shell_cell[3]);

        /* Check DA'AT-20 ARX MAC32 parity vs pp_daat20_seal */
        const uint64_t k0 = rng ^ UINT64_C(0x1122334455667788);
        const uint64_t k1 = pp_arx_mix64(rng, k0);
        if (pp_daat20_seal(1u, 3u, (uint32_t)i, (uint32_t)(i + 7), 0x42u, k0, k1) != 0) return 3;
        const uint64_t w0 = rd_u64_le(g_daat_buf + 0);
        const uint64_t w1 = rd_u64_le(g_daat_buf + 8);
        const uint32_t ref_mac = rd_u32_le(g_daat_buf + 16);
        daat_mac_witness(&w, (int64_t)w0, (int64_t)w1, (int64_t)k0, (int64_t)k1);
        if (w.mac[0] != ref_mac) {
            fprintf(stderr, "mac mismatch at %d: %08x vs %08x\n", i, w.mac[0], ref_mac);
            return 4;
        }
        digest = fnv64(digest, w.mac[0]);
        daat_mac_witness_back(&w, (int64_t)w0, (int64_t)w1, (int64_t)k0, (int64_t)k1);
        if (w.mac[0] != 0u) return 5;
    }

    for (int i = 63; i >= 0; i--) {
        mandate_step_back(&w, deltas[i][0], deltas[i][1], deltas[i][2], deltas[i][3]);
    }
    if (memcmp(&w, &init_snap, sizeof(w)) != 0) return 6;

    printf("%zu bytes, 64 pricklypair mandate and daat20 vectors, %016" PRIx64 ", returned\n",
           sizeof(pp_cavity), digest);
    return 0;
}
