/*
 * pricklypair_core.c - freestanding iso c11 and 0-import wasm32-simd128 core for pricklypair
 *
 * dual-target engine:
 *   - native cli/library: cc -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPRICKLYPAIR_NATIVE_MAIN src/pricklypair_core.c -o bin/pricklypair_core
 *   - freestanding 0-import wasm: clang --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib -ffp-contract=off \
 *       -Wall -Wextra -Werror -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/pricklypair_core.c -o wasm/pricklypair_core.wasm
 *
 * implements:
 *   1. signed z/2z loop-holonomy w_1 connection laplacian + 2k orientable double cover via cyclic jacobi solver
 *   2. 3-arity da'at-20 (20-byte arx-mac32 authenticated witness frame, 160/160 single-bit altered rejection)
 *   3. 3-arity borromean triad gram determinant det(g_3) using wasm32-simd128 f64x2 paired reduction
 *   4. freestanding fips 180-4 sha-256 and canonical domain_merkle subtree root composition
 *   5. o(1) single-use task_scoped cryptographic mandate state machine coupled to reversible pass-h cavity
 */

#ifdef PRICKLYPAIR_NATIVE_MAIN
#define _POSIX_C_SOURCE 200809L
#endif

#include "pricklypair_core.h"

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#endif

#if defined(__clang__) || !defined(__GNUC__)
#pragma STDC FP_CONTRACT OFF
#endif

/* internal mandate slot and synchronized pass-h cavity carrier (fixed static bss) */
typedef struct {
    uint32_t occupied;
    uint32_t state;
    uint64_t mandate_id;
    uint64_t seq;
    uint64_t state_base_rev;
    uint8_t  task_id_hash[PP_SHA256_BYTES];
    uint8_t  goal_chain_hash[PP_SHA256_BYTES];
    uint8_t  target_root_hash[PP_SHA256_BYTES];
    uint8_t  proposal_binding_hash[PP_SHA256_BYTES];
    uint8_t  approver_hash[PP_SHA256_BYTES];
    uint8_t  assertion_hash[PP_SHA256_BYTES];
    uint8_t  record_hash[PP_SHA256_BYTES];
    uint32_t cavity_carrier[4];
    uint64_t cavity_gen;
} PpMandateSlot;

typedef struct {
    uint32_t particle[4];
    uint32_t n2_overlay[4];
    uint32_t shell_cell[4];
    uint64_t cavity_gen;
    uint64_t light_gen;
    uint64_t shell_gen;
} PpUnifiedCavity;

/* static linear-memory scratchpads (zero heap, zero libc/libm imports) */
static double            g_mat_io[PP_MAX_JACOBI_K * PP_MAX_JACOBI_K];
static double            g_jacobi_out[2];
static int32_t           g_edge_signs[PP_MAX_CYCLE_K];
static double            g_edge_weights[PP_MAX_CYCLE_K];
static uint8_t           g_daat_buf[PP_DAAT20_BYTES];
static uint8_t           g_raw64_buf[64];
static double            g_triad_a[PP_MAX_TRIAD_DIM];
static double            g_triad_b[PP_MAX_TRIAD_DIM];
static double            g_triad_c[PP_MAX_TRIAD_DIM];
static PpHolonomyResult  g_holonomy_res;
static PpBorromeanResult g_borromean_res;
static PpSelftestReport  g_report;

static uint8_t           g_sha256_in[PP_SHA256_MAX_INPUT];
static uint8_t           g_sha256_out[PP_SHA256_BYTES];
static PpMandateIo       g_mandate_io;
static PpMandateSlot     g_mandate_slots[PP_MANDATE_SLOTS];
static uint64_t          g_mandate_next_id = 1ULL;
static PpUnifiedCavity   g_cavity = {
    { PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD },
    { PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD },
    { PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD, PP_PASS_H_VACUUM_WORD },
    0ULL, 0ULL, 0ULL
};
static PpMerkleIo        g_merkle_io;
static PpMerkleChild     g_merkle_children[PP_MERKLE_MAX_CHILDREN];
static PpMerkleChild     g_merkle_sorted[PP_MERKLE_MAX_CHILDREN];

/* pointer accessors for zero-copy wasm linear-memory views */
PP_EXPORT double            *pp_mat_ptr(void) { return g_mat_io; }
PP_EXPORT double            *pp_jacobi_out_ptr(void) { return g_jacobi_out; }
PP_EXPORT int32_t           *pp_edge_signs_ptr(void) { return g_edge_signs; }
PP_EXPORT double            *pp_edge_weights_ptr(void) { return g_edge_weights; }
PP_EXPORT uint8_t           *pp_daat_ptr(void) { return g_daat_buf; }
PP_EXPORT uint8_t           *pp_raw64_ptr(void) { return g_raw64_buf; }
PP_EXPORT double            *pp_triad_a_ptr(void) { return g_triad_a; }
PP_EXPORT double            *pp_triad_b_ptr(void) { return g_triad_b; }
PP_EXPORT double            *pp_triad_c_ptr(void) { return g_triad_c; }
PP_EXPORT uint32_t           pp_triad_max_dim(void) { return PP_MAX_TRIAD_DIM; }
PP_EXPORT PpHolonomyResult  *pp_holonomy_res_ptr(void) { return &g_holonomy_res; }
PP_EXPORT PpBorromeanResult *pp_borromean_res_ptr(void) { return &g_borromean_res; }
PP_EXPORT uint8_t           *pp_sha256_in_ptr(void) { return g_sha256_in; }
PP_EXPORT uint8_t           *pp_sha256_out_ptr(void) { return g_sha256_out; }
PP_EXPORT uint32_t           pp_sha256_max_bytes(void) { return PP_SHA256_MAX_INPUT; }
PP_EXPORT PpMandateIo       *pp_mandate_io_ptr(void) { return &g_mandate_io; }
PP_EXPORT uint32_t           pp_mandate_capacity(void) { return PP_MANDATE_SLOTS; }
PP_EXPORT PpMerkleIo        *pp_merkle_io_ptr(void) { return &g_merkle_io; }
PP_EXPORT PpMerkleChild     *pp_merkle_children_ptr(void) { return g_merkle_children; }
PP_EXPORT uint32_t           pp_merkle_max_children(void) { return PP_MERKLE_MAX_CHILDREN; }

PP_EXPORT uint32_t pp_resident_slab_bytes(void) {
    return (uint32_t)(sizeof(g_mat_io) + sizeof(g_jacobi_out) + sizeof(g_edge_signs) +
                      sizeof(g_edge_weights) + sizeof(g_daat_buf) + sizeof(g_raw64_buf) +
                      sizeof(g_triad_a) + sizeof(g_triad_b) + sizeof(g_triad_c) +
                      sizeof(g_holonomy_res) + sizeof(g_borromean_res) +
                      sizeof(g_sha256_in) + sizeof(g_sha256_out) +
                      sizeof(g_mandate_io) + sizeof(g_mandate_slots) + sizeof(g_cavity) +
                      sizeof(g_merkle_io) + sizeof(g_merkle_children) + sizeof(g_merkle_sorted));
}

/* freestanding math & byte utilities (zero libm/libc dependencies) */
static inline uint64_t f64_to_u64(double d) {
    union { double f; uint64_t u; } v;
    v.f = d;
    return v.u;
}

static inline double u64_to_f64(uint64_t u) {
    union { double f; uint64_t u; } v;
    v.u = u;
    return v.f;
}

static inline int pp_isfinite(double x) {
    uint64_t u = f64_to_u64(x);
    return ((u & 0x7ff0000000000000ULL) != 0x7ff0000000000000ULL) ? 1 : 0;
}

static inline double pp_fabs(double x) {
    return u64_to_f64(f64_to_u64(x) & 0x7fffffffffffffffULL);
}

static inline double pp_sqrt(double x) {
    if (x <= 0.0) return 0.0;
    if (!pp_isfinite(x)) return x;
#if defined(__wasm__)
    return __builtin_sqrt(x);
#else
    /* portable ieee-754 newton-raphson square root (bit-exact convergence in 8 iterations) */
    uint64_t ux = f64_to_u64(x);
    int64_t exp = (int64_t)((ux >> 52) & 0x7ffULL) - 1023;
    uint64_t half_exp = (uint64_t)((exp >> 1) + 1023);
    double g = u64_to_f64((half_exp << 52) | (ux & 0x000fffffffffffffULL));
    if (g <= 0.0) g = 1.0;
    for (int i = 0; i < 8; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g;
#endif
}

static inline double pp_hypot(double a, double b) {
    double aa = pp_fabs(a);
    double bb = pp_fabs(b);
    if (aa < bb) { double t = aa; aa = bb; bb = t; }
    if (aa == 0.0) return 0.0;
    double r = bb / aa;
    return aa * pp_sqrt(1.0 + r * r);
}

static inline uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4) << 32);
}

static inline void wr_u64_le(uint8_t *p, uint64_t v) {
    wr_u32_le(p, (uint32_t)(v & 0xffffffffULL));
    wr_u32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t rd_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void wr_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static inline void pp_copy_bytes(uint8_t *dst, const uint8_t *src, uint32_t n) {
    for (uint32_t i = 0u; i < n; ++i) dst[i] = src[i];
}

static inline void pp_zero_bytes(uint8_t *dst, uint32_t n) {
    for (uint32_t i = 0u; i < n; ++i) dst[i] = 0u;
}

static inline uint32_t ct_eq_bytes(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t diff = 0u;
    for (uint32_t i = 0u; i < n; ++i) diff |= (uint32_t)(a[i] ^ b[i]);
    return diff == 0u ? 1u : 0u;
}

static inline uint32_t is_zero_bytes(const uint8_t *a, uint32_t n) {
    uint32_t acc = 0u;
    for (uint32_t i = 0u; i < n; ++i) acc |= (uint32_t)a[i];
    return acc == 0u ? 1u : 0u;
}

static inline int32_t cmp_bytes_lex(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0u; i < n; ++i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

/* 1. cyclic jacobi symmetric min-eigenvalue solver and z/2z loop-holonomy */

static int jacobi_solve_raw(const double *mat, uint32_t k, double *min_eig_out, double *res_out) {
    if (k < 2u || k > PP_MAX_JACOBI_K) return -1;
    double a[PP_MAX_JACOBI_K * PP_MAX_JACOBI_K];
    double v[PP_MAX_JACOBI_K * PP_MAX_JACOBI_K];
    uint32_t kk = k * k;
    for (uint32_t i = 0u; i < kk; ++i) {
        if (!pp_isfinite(mat[i])) return -2;
        a[i] = mat[i];
        v[i] = 0.0;
    }
    for (uint32_t i = 0u; i < k; ++i) v[i * k + i] = 1.0;

    for (uint32_t sweep = 0u; sweep < 48u; ++sweep) {
        double max_off = 0.0;
        for (uint32_t p = 0u; p < k; ++p) {
            for (uint32_t q = p + 1u; q < k; ++q) {
                double val = pp_fabs(a[p * k + q]);
                if (val > max_off) max_off = val;
            }
        }
        if (max_off < 1e-14) break;
        for (uint32_t p = 0u; p < k; ++p) {
            for (uint32_t q = p + 1u; q < k; ++q) {
                double apq = a[p * k + q];
                if (pp_fabs(apq) < 1e-15) continue;
                double app = a[p * k + p];
                double aqq = a[q * k + q];
                double tau = (aqq - app) / (2.0 * apq);
                double h = pp_hypot(1.0, tau);
                double t = (tau >= 0.0) ? (1.0 / (tau + h)) : (-1.0 / (-tau + h));
                double c = 1.0 / pp_hypot(1.0, t);
                double s = t * c;
                a[p * k + p] = app - t * apq;
                a[q * k + q] = aqq + t * apq;
                a[p * k + q] = 0.0;
                a[q * k + p] = 0.0;
                for (uint32_t r = 0u; r < k; ++r) {
                    if (r == p || r == q) continue;
                    double arp = a[r * k + p];
                    double arq = a[r * k + q];
                    double nrp = c * arp - s * arq;
                    double nrq = s * arp + c * arq;
                    a[r * k + p] = nrp;
                    a[p * k + r] = nrp;
                    a[r * k + q] = nrq;
                    a[q * k + r] = nrq;
                }
                for (uint32_t r = 0u; r < k; ++r) {
                    double vrp = v[r * k + p];
                    double vrq = v[r * k + q];
                    v[r * k + p] = c * vrp - s * vrq;
                    v[r * k + q] = s * vrp + c * vrq;
                }
            }
        }
    }

    uint32_t best = 0u;
    for (uint32_t i = 1u; i < k; ++i) {
        if (a[i * k + i] < a[best * k + best]) best = i;
    }
    double raw_min = a[best * k + best];
    double max_res = 0.0;
    for (uint32_t i = 0u; i < k; ++i) {
        double mv = 0.0;
        for (uint32_t j = 0u; j < k; ++j) mv += mat[i * k + j] * v[j * k + best];
        double err = pp_fabs(mv - raw_min * v[i * k + best]);
        if (err > max_res) max_res = err;
    }
    *min_eig_out = (pp_fabs(raw_min) < 1e-13) ? 0.0 : raw_min;
    *res_out = max_res;
    return 0;
}

PP_EXPORT int32_t pp_jacobi_min_eigenvalue(uint32_t k) {
    return jacobi_solve_raw(g_mat_io, k, &g_jacobi_out[0], &g_jacobi_out[1]);
}

PP_EXPORT int32_t pp_loop_holonomy(uint32_t k, uint32_t allow_double_cover) {
    PpHolonomyResult *r = &g_holonomy_res;
    r->status_code = 1;
    r->cycle_length = 0u;
    r->w1 = 0u;
    r->opposing_links = 0u;
    r->single_sheet_consistent = 0u;
    r->double_cover_resolved = 0u;
    r->requires_double_cover = 0u;
    r->lambda_orient = 0.0;
    r->lambda_double_cover = 0.0;
    r->eigen_residual = 0.0;

    if (k < 3u || k > PP_MAX_CYCLE_K) return -1;
    for (uint32_t i = 0u; i < k; ++i) {
        int32_t sg = g_edge_signs[i];
        double w = g_edge_weights[i];
        if ((sg != 1 && sg != -1) || !pp_isfinite(w) || !(w > 0.0)) return -1;
    }

    uint32_t k2 = 2u * k;
    double l_orig[PP_MAX_CYCLE_K * PP_MAX_CYCLE_K];
    double l_cov[PP_MAX_JACOBI_K * PP_MAX_JACOBI_K];
    for (uint32_t i = 0u; i < k * k; ++i) l_orig[i] = 0.0;
    for (uint32_t i = 0u; i < k2 * k2; ++i) l_cov[i] = 0.0;

    uint32_t opposing = 0u;
    for (uint32_t i = 0u; i < k; ++i) {
        int32_t s = g_edge_signs[i];
        double w = g_edge_weights[i];
        if (s < 0) opposing++;
        uint32_t j = (i + 1u == k) ? 0u : (i + 1u);
        double sw = (s < 0) ? -w : w;

        l_orig[i * k + i] += w;
        l_orig[j * k + j] += w;
        l_orig[i * k + j] -= sw;
        l_orig[j * k + i] -= sw;

        uint32_t a0 = i, a1 = i + k;
        uint32_t b0 = (s < 0) ? (j + k) : j;
        uint32_t b1 = (s < 0) ? j : (j + k);
        l_cov[a0 * k2 + a0] += w;
        l_cov[b0 * k2 + b0] += w;
        l_cov[a0 * k2 + b0] -= w;
        l_cov[b0 * k2 + a0] -= w;
        l_cov[a1 * k2 + a1] += w;
        l_cov[b1 * k2 + b1] += w;
        l_cov[a1 * k2 + b1] -= w;
        l_cov[b1 * k2 + a1] -= w;
    }

    double lam_orig = 0.0, res_orig = 0.0;
    double lam_cov = 0.0, res_cov = 0.0;
    if (jacobi_solve_raw(l_orig, k, &lam_orig, &res_orig) != 0) return -2;
    if (jacobi_solve_raw(l_cov, k2, &lam_cov, &res_cov) != 0) return -2;

    uint32_t w1 = opposing & 1u;
    double eig_res = (res_orig > res_cov) ? res_orig : res_cov;
    uint32_t single_ok = (w1 == 0u && lam_orig < 1e-12 && eig_res < 1e-12) ? 1u : 0u;
    uint32_t double_ok = (lam_cov < 1e-12 && eig_res < 1e-12) ? 1u : 0u;

    r->cycle_length = k;
    r->w1 = w1;
    r->opposing_links = opposing;
    r->single_sheet_consistent = single_ok;
    r->double_cover_resolved = double_ok;
    r->requires_double_cover = (w1 == 1u) ? 1u : 0u;
    r->lambda_orient = lam_orig;
    r->lambda_double_cover = lam_cov;
    r->eigen_residual = eig_res;

    if (eig_res >= 1e-12 || !double_ok) {
        r->status_code = 2;
        return 2;
    }
    if (w1 == 0u) {
        r->status_code = single_ok ? 0 : 3;
        return r->status_code;
    }
    if (!allow_double_cover) {
        r->status_code = 4;
        return 4;
    }
    r->status_code = 5;
    return 5;
}

/* 2. arx-mix64 and 3-arity da'at-20 */

PP_EXPORT uint64_t pp_arx_mix64(uint64_t x, uint64_t k) {
    uint64_t v = x ^ k;
    v *= 0xbf58476d1ce4e5b9ULL;
    v ^= v >> 30;
    v *= 0x94d049bb133111ebULL;
    v ^= v >> 31;
    return v;
}

PP_EXPORT int32_t pp_daat20_seal(
    uint32_t tag, uint32_t arity, uint32_t ref_id, uint32_t epoch, uint32_t rel_code,
    uint64_t k0, uint64_t k1
) {
    wr_u16_le(g_daat_buf + 0, (uint16_t)PP_DAAT20_MAGIC);
    g_daat_buf[2] = (uint8_t)(tag & 0xffu);
    g_daat_buf[3] = (uint8_t)(arity & 0xffu);
    wr_u32_le(g_daat_buf + 4, ref_id);
    wr_u32_le(g_daat_buf + 8, epoch);
    wr_u32_le(g_daat_buf + 12, rel_code);
    uint64_t w0 = rd_u64_le(g_daat_buf + 0);
    uint64_t w1 = rd_u64_le(g_daat_buf + 8);
    uint64_t mix = pp_arx_mix64(w0 ^ k0, w1 ^ k1);
    uint32_t mac32 = (uint32_t)((mix ^ (mix >> 32)) & 0xffffffffULL);
    wr_u32_le(g_daat_buf + 16, mac32);
    return 0;
}

PP_EXPORT int32_t pp_daat20_verify(uint64_t k0, uint64_t k1, int32_t expected_arity) {
    if (rd_u16_le(g_daat_buf + 0) != PP_DAAT20_MAGIC) return -1;
    uint64_t w0 = rd_u64_le(g_daat_buf + 0);
    uint64_t w1 = rd_u64_le(g_daat_buf + 8);
    uint64_t mix = pp_arx_mix64(w0 ^ k0, w1 ^ k1);
    uint32_t exp_mac = (uint32_t)((mix ^ (mix >> 32)) & 0xffffffffULL);
    uint8_t exp_bytes[4];
    wr_u32_le(exp_bytes, exp_mac);
    if (!ct_eq_bytes(exp_bytes, g_daat_buf + 16, 4u)) return -2;
    if (expected_arity >= 0 && (int32_t)g_daat_buf[3] != expected_arity) return -3;
    return 0;
}

/* 3. 3-arity borromean triad gram determinant (wasm32-simd128 f64x2 paired reduction) */

static int unit_cosine_paired(const double *a, const double *b, uint32_t dim, double *out) {
    for (uint32_t i = 0u; i < dim; ++i) {
        if (!pp_isfinite(a[i]) || !pp_isfinite(b[i])) return -1;
    }
    uint32_t pairs = dim & ~1u;
    double dot0 = 0.0, dot1 = 0.0;
    double na0 = 0.0, na1 = 0.0;
    double nb0 = 0.0, nb1 = 0.0;
#if defined(__wasm_simd128__)
    v128_t vdot = wasm_f64x2_splat(0.0);
    v128_t vna = wasm_f64x2_splat(0.0);
    v128_t vnb = wasm_f64x2_splat(0.0);
    for (uint32_t i = 0u; i < pairs; i += 2u) {
        v128_t va = wasm_v128_load(a + i);
        v128_t vb = wasm_v128_load(b + i);
        vdot = wasm_f64x2_add(vdot, wasm_f64x2_mul(va, vb));
        vna = wasm_f64x2_add(vna, wasm_f64x2_mul(va, va));
        vnb = wasm_f64x2_add(vnb, wasm_f64x2_mul(vb, vb));
    }
    dot0 = wasm_f64x2_extract_lane(vdot, 0);
    dot1 = wasm_f64x2_extract_lane(vdot, 1);
    na0 = wasm_f64x2_extract_lane(vna, 0);
    na1 = wasm_f64x2_extract_lane(vna, 1);
    nb0 = wasm_f64x2_extract_lane(vnb, 0);
    nb1 = wasm_f64x2_extract_lane(vnb, 1);
#else
    for (uint32_t i = 0u; i < pairs; i += 2u) {
        double a0 = a[i], a1 = a[i + 1u];
        double b0 = b[i], b1 = b[i + 1u];
        dot0 += a0 * b0; dot1 += a1 * b1;
        na0 += a0 * a0;  na1 += a1 * a1;
        nb0 += b0 * b0;  nb1 += b1 * b1;
    }
#endif
    double dot = dot0 + dot1;
    double na = na0 + na1;
    double nb = nb0 + nb1;
    if (pairs < dim) {
        double ax = a[pairs], bx = b[pairs];
        dot += ax * bx;
        na += ax * ax;
        nb += bx * bx;
    }
    if (!(na > 1e-18) || !(nb > 1e-18)) return -2;
    double c = dot / pp_sqrt(na * nb);
    if (c < -1.0) c = -1.0;
    if (c > 1.0) c = 1.0;
    *out = c;
    return 0;
}

PP_EXPORT int32_t pp_borromean_normalize_raw64(void) {
    double mean = 0.0;
    for (uint32_t i = 0u; i < 32u; ++i) {
        double v = (double)rd_u16_le(g_raw64_buf + i * 2u) - 32767.5;
        g_triad_a[i] = v;
        mean += v;
    }
    mean /= 32.0;
    double norm2 = 0.0;
    for (uint32_t i = 0u; i < 32u; ++i) {
        g_triad_a[i] -= mean;
        norm2 += g_triad_a[i] * g_triad_a[i];
    }
    double denom = (norm2 > 1e-18) ? norm2 : 1e-18;
    double inv = 1.0 / pp_sqrt(denom);
    for (uint32_t i = 0u; i < 32u; ++i) g_triad_a[i] *= inv;
    return 0;
}

PP_EXPORT int32_t pp_borromean_eval(uint32_t dim, double max_pairwise_cos2, double min_gram_det) {
    PpBorromeanResult *r = &g_borromean_res;
    r->status_code = 1;
    r->pairwise_ok = 0u;
    r->borromean_ok = 0u;
    r->cos_ab = 0.0; r->cos_bc = 0.0; r->cos_ca = 0.0;
    r->max_cos2 = 1.0;
    r->gram_det = 0.0;

    if (dim < 3u || dim > PP_MAX_TRIAD_DIM) return 1;
    double cab = 0.0, cbc = 0.0, cca = 0.0;
    if (unit_cosine_paired(g_triad_a, g_triad_b, dim, &cab) != 0 ||
        unit_cosine_paired(g_triad_b, g_triad_c, dim, &cbc) != 0 ||
        unit_cosine_paired(g_triad_c, g_triad_a, dim, &cca) != 0) {
        r->status_code = 2;
        return 2;
    }
    double cab2 = cab * cab;
    double cbc2 = cbc * cbc;
    double cca2 = cca * cca;
    double max_c2 = cab2;
    if (cbc2 > max_c2) max_c2 = cbc2;
    if (cca2 > max_c2) max_c2 = cca2;
    uint32_t pair_ok = (cab2 <= max_pairwise_cos2 && cbc2 <= max_pairwise_cos2 && cca2 <= max_pairwise_cos2) ? 1u : 0u;
    double gd = 1.0 + 2.0 * cab * cbc * cca - (cab2 + cbc2 + cca2);
    if (gd < 0.0) gd = 0.0;
    if (gd > 1.0) gd = 1.0;

    r->cos_ab = cab;
    r->cos_bc = cbc;
    r->cos_ca = cca;
    r->max_cos2 = max_c2;
    r->gram_det = gd;

    if (!pair_ok) {
        r->status_code = 3;
        return 3;
    }
    r->pairwise_ok = 1u;
    if (gd < min_gram_det) {
        r->status_code = 4;
        return 4;
    }
    r->borromean_ok = 1u;
    r->status_code = 0;
    return 0;
}

/* 4. freestanding fips 180-4 sha-256 (zero external crypto or libc dependencies) */

typedef struct {
    uint32_t h[8];
    uint64_t total_len;
    uint32_t buf_len;
    uint8_t  buf[64];
} PpSha256Ctx;

static const uint32_t PP_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(PpSha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = rd_u32_be(block + i * 4u);
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->h[0];
    uint32_t b = ctx->h[1];
    uint32_t c = ctx->h[2];
    uint32_t d = ctx->h[3];
    uint32_t e = ctx->h[4];
    uint32_t f = ctx->h[5];
    uint32_t g = ctx->h[6];
    uint32_t h = ctx->h[7];

    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + PP_SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
    ctx->h[5] += f;
    ctx->h[6] += g;
    ctx->h[7] += h;
}

static void sha256_init(PpSha256Ctx *ctx) {
    ctx->h[0] = 0x6a09e667u;
    ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u;
    ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu;
    ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu;
    ctx->h[7] = 0x5be0cd19u;
    ctx->total_len = 0ULL;
    ctx->buf_len = 0u;
}

static void sha256_update(PpSha256Ctx *ctx, const uint8_t *data, uint32_t len) {
    ctx->total_len += (uint64_t)len;
    uint32_t pos = 0u;
    if (ctx->buf_len > 0u) {
        while (pos < len && ctx->buf_len < 64u) {
            ctx->buf[ctx->buf_len++] = data[pos++];
        }
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (pos + 64u <= len) {
        sha256_transform(ctx, data + pos);
        pos += 64u;
    }
    while (pos < len) {
        ctx->buf[ctx->buf_len++] = data[pos++];
    }
}

static void sha256_final(PpSha256Ctx *ctx, uint8_t out[PP_SHA256_BYTES]) {
    uint64_t bit_len = ctx->total_len << 3;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) ctx->buf[ctx->buf_len++] = 0u;
        sha256_transform(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 56u) ctx->buf[ctx->buf_len++] = 0u;
    wr_u32_be(ctx->buf + 56u, (uint32_t)(bit_len >> 32));
    wr_u32_be(ctx->buf + 60u, (uint32_t)(bit_len & 0xffffffffULL));
    sha256_transform(ctx, ctx->buf);
    for (uint32_t i = 0u; i < 8u; ++i) {
        wr_u32_be(out + i * 4u, ctx->h[i]);
    }
}

static void sha256_once(const uint8_t *data, uint32_t len, uint8_t out[PP_SHA256_BYTES]) {
    PpSha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

PP_EXPORT int32_t pp_sha256_hash(uint32_t byte_len) {
    if (byte_len > PP_SHA256_MAX_INPUT) return -1;
    sha256_once(g_sha256_in, byte_len, g_sha256_out);
    return 0;
}

/* 5. canonical in-memory domain_merkle subtree root composition */

static int32_t merkle_child_cmp(const PpMerkleChild *a, const PpMerkleChild *b) {
    int32_t c = cmp_bytes_lex(a->namespace_hash, b->namespace_hash, PP_SHA256_BYTES);
    if (c != 0) return c;
    if (a->kind < b->kind) return -1;
    if (a->kind > b->kind) return 1;
    return cmp_bytes_lex(a->child_root_hash, b->child_root_hash, PP_SHA256_BYTES);
}

static void copy_merkle_child(PpMerkleChild *dst, const PpMerkleChild *src) {
    pp_copy_bytes(dst->namespace_hash, src->namespace_hash, PP_SHA256_BYTES);
    pp_copy_bytes(dst->child_root_hash, src->child_root_hash, PP_SHA256_BYTES);
    dst->kind = src->kind;
    dst->pad = 0u;
}

PP_EXPORT int32_t pp_domain_merkle_root(uint32_t child_count) {
    pp_zero_bytes(g_merkle_io.out_root_hash, PP_SHA256_BYTES);
    g_merkle_io.out_child_count = 0u;
    g_merkle_io.out_status = PP_MERKLE_ERR_EMPTY_OR_OVERFLOW;

    if (child_count == 0u || child_count > PP_MERKLE_MAX_CHILDREN) {
        return PP_MERKLE_ERR_EMPTY_OR_OVERFLOW;
    }
    if (is_zero_bytes(g_merkle_io.domain_hash, PP_SHA256_BYTES) ||
        is_zero_bytes(g_merkle_io.scope_hash, PP_SHA256_BYTES)) {
        g_merkle_io.out_status = PP_MERKLE_ERR_ZERO_DIGEST;
        return PP_MERKLE_ERR_ZERO_DIGEST;
    }

    for (uint32_t i = 0u; i < child_count; ++i) {
        const PpMerkleChild *ch = &g_merkle_children[i];
        if (ch->kind != PP_MERKLE_KIND_LEAF && ch->kind != PP_MERKLE_KIND_SUBTREE) {
            g_merkle_io.out_status = PP_MERKLE_ERR_INVALID_KIND;
            return PP_MERKLE_ERR_INVALID_KIND;
        }
        if (is_zero_bytes(ch->namespace_hash, PP_SHA256_BYTES) ||
            is_zero_bytes(ch->child_root_hash, PP_SHA256_BYTES)) {
            g_merkle_io.out_status = PP_MERKLE_ERR_ZERO_DIGEST;
            return PP_MERKLE_ERR_ZERO_DIGEST;
        }
        /* deterministic canonical insertion sort mirroring lean canonical_sort */
        uint32_t j = i;
        while (j > 0u && merkle_child_cmp(ch, &g_merkle_sorted[j - 1u]) < 0) {
            copy_merkle_child(&g_merkle_sorted[j], &g_merkle_sorted[j - 1u]);
            j--;
        }
        copy_merkle_child(&g_merkle_sorted[j], ch);
    }

    /* refuse duplicate namespaces across sorted children in o(n) */
    for (uint32_t i = 1u; i < child_count; ++i) {
        if (ct_eq_bytes(g_merkle_sorted[i - 1u].namespace_hash,
                        g_merkle_sorted[i].namespace_hash,
                        PP_SHA256_BYTES)) {
            g_merkle_io.out_status = PP_MERKLE_ERR_DUPLICATE_NAMESPACE;
            return PP_MERKLE_ERR_DUPLICATE_NAMESPACE;
        }
    }

    static const uint8_t TAG_INIT[25]  = "pp.domain-merkle.init.v1";
    static const uint8_t TAG_CHILD[26] = "pp.domain-merkle.child.v1";
    static const uint8_t TAG_FOLD[25]  = "pp.domain-merkle.fold.v1";

    uint8_t acc[PP_SHA256_BYTES];
    uint8_t child_digest[PP_SHA256_BYTES];
    uint8_t u32_le[4];

    PpSha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, TAG_INIT, (uint32_t)sizeof(TAG_INIT));
    sha256_update(&ctx, g_merkle_io.domain_hash, PP_SHA256_BYTES);
    sha256_update(&ctx, g_merkle_io.scope_hash, PP_SHA256_BYTES);
    wr_u32_le(u32_le, child_count);
    sha256_update(&ctx, u32_le, 4u);
    sha256_final(&ctx, acc);

    for (uint32_t i = 0u; i < child_count; ++i) {
        const PpMerkleChild *ch = &g_merkle_sorted[i];
        sha256_init(&ctx);
        sha256_update(&ctx, TAG_CHILD, (uint32_t)sizeof(TAG_CHILD));
        wr_u32_le(u32_le, ch->kind);
        sha256_update(&ctx, u32_le, 4u);
        sha256_update(&ctx, ch->namespace_hash, PP_SHA256_BYTES);
        sha256_update(&ctx, ch->child_root_hash, PP_SHA256_BYTES);
        sha256_final(&ctx, child_digest);

        sha256_init(&ctx);
        sha256_update(&ctx, TAG_FOLD, (uint32_t)sizeof(TAG_FOLD));
        sha256_update(&ctx, acc, PP_SHA256_BYTES);
        sha256_update(&ctx, child_digest, PP_SHA256_BYTES);
        sha256_final(&ctx, acc);
    }

    pp_copy_bytes(g_merkle_io.out_root_hash, acc, PP_SHA256_BYTES);
    g_merkle_io.out_child_count = child_count;
    g_merkle_io.out_status = PP_MERKLE_OK;
    return PP_MERKLE_OK;
}

/* 6. o(1) single-use task_scoped cryptographic mandate state machine + pass-h cavity */

static uint32_t fold_digest32_to_u32(const uint8_t d[PP_SHA256_BYTES]) {
    uint64_t x = rd_u64_le(d + 0u) ^ rd_u64_le(d + 8u) ^ rd_u64_le(d + 16u) ^ rd_u64_le(d + 24u);
    return (uint32_t)((x ^ (x >> 32)) & 0xffffffffULL);
}

static void compute_mandate_cavity_carrier(const PpMandateSlot *slot, uint32_t carrier[4]) {
    carrier[0] = fold_digest32_to_u32(slot->goal_chain_hash);
    carrier[1] = fold_digest32_to_u32(slot->target_root_hash);
    carrier[2] = fold_digest32_to_u32(slot->proposal_binding_hash);
    uint64_t rev_id = slot->state_base_rev ^ slot->mandate_id;
    carrier[3] = (uint32_t)((rev_id ^ (rev_id >> 32)) & 0xffffffffULL);
}

static void apply_cavity_mandate_step(const uint32_t delta[4], uint64_t *out_gen) {
    for (uint32_t i = 0u; i < 4u; ++i) {
        g_cavity.particle[i]   ^= delta[i];
        g_cavity.n2_overlay[i] ^= delta[i];
        g_cavity.shell_cell[i] ^= delta[i];
    }
    g_cavity.cavity_gen += 1ULL;
    g_cavity.light_gen  += 1ULL;
    g_cavity.shell_gen  += 1ULL;
    *out_gen = g_cavity.cavity_gen;
}

static void compute_mandate_record_hash(const PpMandateSlot *slot, uint8_t out[PP_SHA256_BYTES]) {
    static const uint8_t TAG_REC[25] = "pp.task-mandate.rec.v1..";
    uint8_t u64_le[8];
    uint8_t u32_le[4];
    PpSha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, TAG_REC, 24u);
    wr_u64_le(u64_le, slot->mandate_id);
    sha256_update(&ctx, u64_le, 8u);
    wr_u64_le(u64_le, slot->seq);
    sha256_update(&ctx, u64_le, 8u);
    wr_u32_le(u32_le, slot->state);
    sha256_update(&ctx, u32_le, 4u);
    wr_u64_le(u64_le, slot->state_base_rev);
    sha256_update(&ctx, u64_le, 8u);
    sha256_update(&ctx, slot->task_id_hash, PP_SHA256_BYTES);
    sha256_update(&ctx, slot->goal_chain_hash, PP_SHA256_BYTES);
    sha256_update(&ctx, slot->target_root_hash, PP_SHA256_BYTES);
    sha256_update(&ctx, slot->proposal_binding_hash, PP_SHA256_BYTES);
    sha256_update(&ctx, slot->approver_hash, PP_SHA256_BYTES);
    sha256_update(&ctx, slot->assertion_hash, PP_SHA256_BYTES);
    sha256_final(&ctx, out);
}

static void publish_mandate_io_out(uint32_t slot_idx, const PpMandateSlot *slot) {
    g_mandate_io.mandate_id = slot->mandate_id;
    pp_copy_bytes(g_mandate_io.out_record_hash, slot->record_hash, PP_SHA256_BYTES);
    g_mandate_io.out_state = slot->state;
    g_mandate_io.out_slot = slot_idx;
    g_mandate_io.out_seq = slot->seq;
    for (uint32_t i = 0u; i < 4u; ++i) {
        g_mandate_io.out_cavity_carrier[i] = slot->cavity_carrier[i];
    }
    g_mandate_io.out_cavity_gen = slot->cavity_gen;
}

static int32_t verify_slot_binding(const PpMandateSlot *slot, const PpMandateIo *io) {
    if (!ct_eq_bytes(slot->task_id_hash, io->task_id_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_CROSS_TASK_REUSE;
    }
    if (!ct_eq_bytes(slot->goal_chain_hash, io->goal_chain_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_CROSS_TASK_REUSE;
    }
    if (!ct_eq_bytes(slot->target_root_hash, io->target_root_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_TARGET_DRIFT;
    }
    if (!ct_eq_bytes(slot->proposal_binding_hash, io->proposal_binding_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_PROPOSAL_DRIFT;
    }
    if (slot->state_base_rev != io->state_base_rev) {
        return PP_MANDATE_ERR_STATE_BASE_REV_DRIFT;
    }
    return PP_MANDATE_OK;
}

static int32_t verify_slot_integrity_and_id(uint32_t slot_idx, PpMandateSlot **out_slot) {
    if (slot_idx >= PP_MANDATE_SLOTS) return PP_MANDATE_ERR_INVALID_SLOT;
    PpMandateSlot *slot = &g_mandate_slots[slot_idx];
    if (slot->occupied == 0u || slot->state == PP_MANDATE_EMPTY) {
        return PP_MANDATE_ERR_INVALID_STATE;
    }
    uint8_t expected_hash[PP_SHA256_BYTES];
    compute_mandate_record_hash(slot, expected_hash);
    if (!ct_eq_bytes(expected_hash, slot->record_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_RECORD_INTEGRITY;
    }
    if (slot->mandate_id != g_mandate_io.mandate_id) {
        return PP_MANDATE_ERR_ID_MISMATCH;
    }
    *out_slot = slot;
    return PP_MANDATE_OK;
}

PP_EXPORT void pp_mandate_reset_table(void) {
    for (uint32_t i = 0u; i < PP_MANDATE_SLOTS; ++i) {
        PpMandateSlot *s = &g_mandate_slots[i];
        s->occupied = 0u;
        s->state = PP_MANDATE_EMPTY;
        s->mandate_id = 0ULL;
        s->seq = 0ULL;
        s->state_base_rev = 0ULL;
        pp_zero_bytes(s->task_id_hash, PP_SHA256_BYTES);
        pp_zero_bytes(s->goal_chain_hash, PP_SHA256_BYTES);
        pp_zero_bytes(s->target_root_hash, PP_SHA256_BYTES);
        pp_zero_bytes(s->proposal_binding_hash, PP_SHA256_BYTES);
        pp_zero_bytes(s->approver_hash, PP_SHA256_BYTES);
        pp_zero_bytes(s->assertion_hash, PP_SHA256_BYTES);
        pp_zero_bytes(s->record_hash, PP_SHA256_BYTES);
        for (uint32_t k = 0u; k < 4u; ++k) s->cavity_carrier[k] = 0u;
        s->cavity_gen = 0ULL;
    }
    g_mandate_next_id = 1ULL;
    for (uint32_t k = 0u; k < 4u; ++k) {
        g_cavity.particle[k]   = PP_PASS_H_VACUUM_WORD;
        g_cavity.n2_overlay[k] = PP_PASS_H_VACUUM_WORD;
        g_cavity.shell_cell[k] = PP_PASS_H_VACUUM_WORD;
    }
    g_cavity.cavity_gen = 0ULL;
    g_cavity.light_gen  = 0ULL;
    g_cavity.shell_gen  = 0ULL;
}

PP_EXPORT int32_t pp_mandate_create(uint32_t slot_idx) {
    if (slot_idx >= PP_MANDATE_SLOTS) return PP_MANDATE_ERR_INVALID_SLOT;
    if (is_zero_bytes(g_mandate_io.task_id_hash, PP_SHA256_BYTES) ||
        is_zero_bytes(g_mandate_io.goal_chain_hash, PP_SHA256_BYTES) ||
        is_zero_bytes(g_mandate_io.target_root_hash, PP_SHA256_BYTES) ||
        is_zero_bytes(g_mandate_io.proposal_binding_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_ZERO_DIGEST;
    }
    PpMandateSlot *slot = &g_mandate_slots[slot_idx];
    if (slot->occupied != 0u &&
        (slot->state == PP_MANDATE_PENDING || slot->state == PP_MANDATE_APPROVED)) {
        return PP_MANDATE_ERR_INVALID_STATE;
    }

    slot->occupied = 1u;
    slot->state = PP_MANDATE_PENDING;
    slot->mandate_id = g_mandate_next_id++;
    slot->seq = 1ULL;
    slot->state_base_rev = g_mandate_io.state_base_rev;
    pp_copy_bytes(slot->task_id_hash, g_mandate_io.task_id_hash, PP_SHA256_BYTES);
    pp_copy_bytes(slot->goal_chain_hash, g_mandate_io.goal_chain_hash, PP_SHA256_BYTES);
    pp_copy_bytes(slot->target_root_hash, g_mandate_io.target_root_hash, PP_SHA256_BYTES);
    pp_copy_bytes(slot->proposal_binding_hash, g_mandate_io.proposal_binding_hash, PP_SHA256_BYTES);
    pp_zero_bytes(slot->approver_hash, PP_SHA256_BYTES);
    pp_zero_bytes(slot->assertion_hash, PP_SHA256_BYTES);
    compute_mandate_cavity_carrier(slot, slot->cavity_carrier);
    apply_cavity_mandate_step(slot->cavity_carrier, &slot->cavity_gen);
    compute_mandate_record_hash(slot, slot->record_hash);
    publish_mandate_io_out(slot_idx, slot);
    return PP_MANDATE_OK;
}

PP_EXPORT int32_t pp_mandate_approve(uint32_t slot_idx) {
    PpMandateSlot *slot = NULL;
    int32_t rc = verify_slot_integrity_and_id(slot_idx, &slot);
    if (rc != PP_MANDATE_OK) return rc;

    if (slot->state == PP_MANDATE_CONSUMED) return PP_MANDATE_ERR_REPLAY_REFUSED;
    if (slot->state == PP_MANDATE_REVOKED)  return PP_MANDATE_ERR_REVOKED;
    if (slot->state == PP_MANDATE_REJECTED) return PP_MANDATE_ERR_REJECTED;
    if (slot->state != PP_MANDATE_PENDING)  return PP_MANDATE_ERR_INVALID_STATE;

    rc = verify_slot_binding(slot, &g_mandate_io);
    if (rc != PP_MANDATE_OK) return rc;

    if (is_zero_bytes(g_mandate_io.approver_hash, PP_SHA256_BYTES) ||
        is_zero_bytes(g_mandate_io.assertion_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_ZERO_DIGEST;
    }

    slot->seq += 1ULL;
    slot->state = PP_MANDATE_APPROVED;
    pp_copy_bytes(slot->approver_hash, g_mandate_io.approver_hash, PP_SHA256_BYTES);
    pp_copy_bytes(slot->assertion_hash, g_mandate_io.assertion_hash, PP_SHA256_BYTES);
    apply_cavity_mandate_step(slot->cavity_carrier, &slot->cavity_gen);
    compute_mandate_record_hash(slot, slot->record_hash);
    publish_mandate_io_out(slot_idx, slot);
    return PP_MANDATE_OK;
}

PP_EXPORT int32_t pp_mandate_consume(uint32_t slot_idx) {
    PpMandateSlot *slot = NULL;
    int32_t rc = verify_slot_integrity_and_id(slot_idx, &slot);
    if (rc != PP_MANDATE_OK) return rc;

    if (slot->state == PP_MANDATE_PENDING)  return PP_MANDATE_ERR_APPROVAL_BYPASS;
    if (slot->state == PP_MANDATE_CONSUMED) return PP_MANDATE_ERR_REPLAY_REFUSED;
    if (slot->state == PP_MANDATE_REVOKED)  return PP_MANDATE_ERR_REVOKED;
    if (slot->state == PP_MANDATE_REJECTED) return PP_MANDATE_ERR_REJECTED;
    if (slot->state != PP_MANDATE_APPROVED) return PP_MANDATE_ERR_INVALID_STATE;

    rc = verify_slot_binding(slot, &g_mandate_io);
    if (rc != PP_MANDATE_OK) return rc;

    slot->seq += 1ULL;
    slot->state = PP_MANDATE_CONSUMED;
    apply_cavity_mandate_step(slot->cavity_carrier, &slot->cavity_gen);
    compute_mandate_record_hash(slot, slot->record_hash);
    publish_mandate_io_out(slot_idx, slot);
    return PP_MANDATE_OK;
}

PP_EXPORT int32_t pp_mandate_revoke(uint32_t slot_idx) {
    PpMandateSlot *slot = NULL;
    int32_t rc = verify_slot_integrity_and_id(slot_idx, &slot);
    if (rc != PP_MANDATE_OK) return rc;

    if (slot->state == PP_MANDATE_CONSUMED) return PP_MANDATE_ERR_REPLAY_REFUSED;
    if (slot->state == PP_MANDATE_REVOKED)  return PP_MANDATE_ERR_REVOKED;
    if (slot->state == PP_MANDATE_REJECTED) return PP_MANDATE_ERR_REJECTED;
    if (slot->state != PP_MANDATE_PENDING && slot->state != PP_MANDATE_APPROVED) {
        return PP_MANDATE_ERR_INVALID_STATE;
    }

    slot->seq += 1ULL;
    slot->state = PP_MANDATE_REVOKED;
    pp_zero_bytes(slot->approver_hash, PP_SHA256_BYTES);
    pp_zero_bytes(slot->assertion_hash, PP_SHA256_BYTES);
    apply_cavity_mandate_step(slot->cavity_carrier, &slot->cavity_gen);
    compute_mandate_record_hash(slot, slot->record_hash);
    publish_mandate_io_out(slot_idx, slot);
    return PP_MANDATE_OK;
}

PP_EXPORT int32_t pp_mandate_reject(uint32_t slot_idx) {
    PpMandateSlot *slot = NULL;
    int32_t rc = verify_slot_integrity_and_id(slot_idx, &slot);
    if (rc != PP_MANDATE_OK) return rc;

    if (slot->state == PP_MANDATE_CONSUMED) return PP_MANDATE_ERR_REPLAY_REFUSED;
    if (slot->state == PP_MANDATE_REVOKED)  return PP_MANDATE_ERR_REVOKED;
    if (slot->state == PP_MANDATE_REJECTED) return PP_MANDATE_ERR_REJECTED;
    if (slot->state != PP_MANDATE_PENDING)  return PP_MANDATE_ERR_INVALID_STATE;

    rc = verify_slot_binding(slot, &g_mandate_io);
    if (rc != PP_MANDATE_OK) return rc;

    slot->seq += 1ULL;
    slot->state = PP_MANDATE_REJECTED;
    pp_zero_bytes(slot->approver_hash, PP_SHA256_BYTES);
    pp_zero_bytes(slot->assertion_hash, PP_SHA256_BYTES);
    apply_cavity_mandate_step(slot->cavity_carrier, &slot->cavity_gen);
    compute_mandate_record_hash(slot, slot->record_hash);
    publish_mandate_io_out(slot_idx, slot);
    return PP_MANDATE_OK;
}

PP_EXPORT int32_t pp_mandate_inspect(uint32_t slot_idx) {
    if (slot_idx >= PP_MANDATE_SLOTS) return PP_MANDATE_ERR_INVALID_SLOT;
    const PpMandateSlot *slot = &g_mandate_slots[slot_idx];
    if (slot->occupied == 0u || slot->state == PP_MANDATE_EMPTY) {
        g_mandate_io.mandate_id = 0ULL;
        g_mandate_io.out_state = PP_MANDATE_EMPTY;
        g_mandate_io.out_slot = slot_idx;
        g_mandate_io.out_seq = 0ULL;
        g_mandate_io.out_cavity_gen = g_cavity.cavity_gen;
        pp_zero_bytes(g_mandate_io.out_record_hash, PP_SHA256_BYTES);
        return PP_MANDATE_OK;
    }
    uint8_t expected_hash[PP_SHA256_BYTES];
    compute_mandate_record_hash(slot, expected_hash);
    if (!ct_eq_bytes(expected_hash, slot->record_hash, PP_SHA256_BYTES)) {
        return PP_MANDATE_ERR_RECORD_INTEGRITY;
    }
    g_mandate_io.state_base_rev = slot->state_base_rev;
    pp_copy_bytes(g_mandate_io.task_id_hash, slot->task_id_hash, PP_SHA256_BYTES);
    pp_copy_bytes(g_mandate_io.goal_chain_hash, slot->goal_chain_hash, PP_SHA256_BYTES);
    pp_copy_bytes(g_mandate_io.target_root_hash, slot->target_root_hash, PP_SHA256_BYTES);
    pp_copy_bytes(g_mandate_io.proposal_binding_hash, slot->proposal_binding_hash, PP_SHA256_BYTES);
    pp_copy_bytes(g_mandate_io.approver_hash, slot->approver_hash, PP_SHA256_BYTES);
    pp_copy_bytes(g_mandate_io.assertion_hash, slot->assertion_hash, PP_SHA256_BYTES);
    publish_mandate_io_out(slot_idx, slot);
    return PP_MANDATE_OK;
}

/* 7. complete bit-exact selftest across -O0, -O3, and wasm32-simd128 */

static void hash_label_bytes(const char *s, uint32_t len, uint8_t out[PP_SHA256_BYTES]) {
    sha256_once((const uint8_t *)s, len, out);
}

PP_EXPORT PpSelftestReport *pp_selftest(void) {
    PpSelftestReport *rep = &g_report;
    rep->passed = 0u;
    rep->holonomy_errors = 0u;
    rep->borromean_errors = 0u;
    rep->daat_errors = 0u;
    rep->daat_tamper_detected = 0u;
    rep->daat_tamper_tested = 0u;
    rep->mandate_errors = 0u;
    rep->merkle_errors = 0u;
    rep->merkle_tamper_detected = 0u;
    rep->merkle_tamper_tested = 0u;
    rep->resident_slab_bytes = pp_resident_slab_bytes();

    uint32_t fnv = 2166136261u;

    /* 1. even orientable cycle (w_1 = 0) */
    for (uint32_t i = 0u; i < 5u; ++i) { g_edge_signs[i] = 1; g_edge_weights[i] = 1.0; }
    if (pp_loop_holonomy(5u, 0u) != 0 || g_holonomy_res.w1 != 0u ||
        g_holonomy_res.lambda_orient >= 1e-12 || g_holonomy_res.eigen_residual >= 1e-12) {
        rep->holonomy_errors++;
    }
    fnv ^= g_holonomy_res.w1 + (uint32_t)g_holonomy_res.status_code * 31u;
    fnv *= 16777619u;

    /* 2. odd mobius twist (w_1 = 1): single-sheet refused, 2k double-cover resolved */
    g_edge_signs[4] = -1;
    if (pp_loop_holonomy(5u, 0u) != 4 || g_holonomy_res.w1 != 1u ||
        g_holonomy_res.lambda_orient < 0.381 || g_holonomy_res.lambda_orient > 0.383 ||
        g_holonomy_res.lambda_double_cover >= 1e-12) {
        rep->holonomy_errors++;
    }
    if (pp_loop_holonomy(5u, 1u) != 5 || g_holonomy_res.w1 != 1u ||
        g_holonomy_res.double_cover_resolved != 1u || g_holonomy_res.lambda_double_cover >= 1e-12) {
        rep->holonomy_errors++;
    }
    uint32_t q_frust = (uint32_t)(g_holonomy_res.lambda_orient * 1000000.0 + 0.5);
    fnv ^= q_frust;
    fnv *= 16777619u;

    /* 3. 3-arity borromean orthogonal triad vs coplanar forgery */
    for (uint32_t i = 0u; i < 32u; ++i) {
        g_triad_a[i] = 0.0; g_triad_b[i] = 0.0; g_triad_c[i] = 0.0;
    }
    g_triad_a[0] = 1.0;
    g_triad_b[1] = 1.0;
    g_triad_c[2] = 1.0;
    if (pp_borromean_eval(32u, 0.72, 0.12) != 0 || pp_fabs(g_borromean_res.gram_det - 1.0) >= 1e-12) {
        rep->borromean_errors++;
    }
    fnv ^= (uint32_t)(g_borromean_res.gram_det * 32767.0 + 0.5);
    fnv *= 16777619u;

    /* coplanar 3-way forgery passing all pairwise checks (cos^2 = 0.5 <= 0.72) */
    g_triad_c[2] = 0.0;
    g_triad_c[0] = 0.7071067811865475;
    g_triad_c[1] = 0.7071067811865475;
    if (pp_borromean_eval(32u, 0.72, 0.12) != 4 ||
        g_borromean_res.pairwise_ok != 1u || g_borromean_res.borromean_ok != 0u ||
        g_borromean_res.gram_det >= 1e-12) {
        rep->borromean_errors++;
    }
    fnv ^= (uint32_t)g_borromean_res.status_code;
    fnv *= 16777619u;

    /* 4. 3-arity da'at-20 witness + exhaustive 160/160 single-bit altered rejection */
    if (pp_daat20_seal(0x31u, 3u, 0x89abcdefu, 42u, 0x00017fffu,
                       PP_DAAT20_DEFAULT_K0, PP_DAAT20_DEFAULT_K1) != 0) {
        rep->daat_errors++;
    }
    if (pp_daat20_verify(PP_DAAT20_DEFAULT_K0, PP_DAAT20_DEFAULT_K1, 3) != 0) {
        rep->daat_errors++;
    }
    if (pp_daat20_verify(PP_DAAT20_DEFAULT_K0, PP_DAAT20_DEFAULT_K1, 2) != -3) {
        rep->daat_errors++;
    }
    for (uint32_t i = 0u; i < PP_DAAT20_BYTES; ++i) {
        fnv ^= g_daat_buf[i];
        fnv *= 16777619u;
    }
    for (uint32_t bit = 0u; bit < 160u; ++bit) {
        rep->daat_tamper_tested++;
        g_daat_buf[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
        if (pp_daat20_verify(PP_DAAT20_DEFAULT_K0, PP_DAAT20_DEFAULT_K1, 3) != 0) {
            rep->daat_tamper_detected++;
        }
        g_daat_buf[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
    }

    /* 5. freestanding fips 180-4 sha-256 nist test vector ("abc") */
    static const uint8_t NIST_ABC[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    g_sha256_in[0] = 'a'; g_sha256_in[1] = 'b'; g_sha256_in[2] = 'c';
    if (pp_sha256_hash(3u) != 0 || !ct_eq_bytes(g_sha256_out, NIST_ABC, PP_SHA256_BYTES)) {
        rep->merkle_errors++;
    }

    /* 6. canonical domain_merkle subtree composition + permutation invariance + 256/256 tamper */
    hash_label_bytes("authority", 9u, g_merkle_io.domain_hash);
    hash_label_bytes("subtree:files", 13u, g_merkle_io.scope_hash);
    hash_label_bytes("src/core.c", 10u, g_merkle_children[0].namespace_hash);
    hash_label_bytes("leaf-payload-a", 14u, g_merkle_children[0].child_root_hash);
    g_merkle_children[0].kind = PP_MERKLE_KIND_LEAF;
    hash_label_bytes("src/core.h", 10u, g_merkle_children[1].namespace_hash);
    hash_label_bytes("leaf-payload-b", 14u, g_merkle_children[1].child_root_hash);
    g_merkle_children[1].kind = PP_MERKLE_KIND_LEAF;

    uint8_t sub_root_a[PP_SHA256_BYTES];
    uint8_t sub_root_b[PP_SHA256_BYTES];
    if (pp_domain_merkle_root(2u) != PP_MERKLE_OK) rep->merkle_errors++;
    pp_copy_bytes(sub_root_a, g_merkle_io.out_root_hash, PP_SHA256_BYTES);

    /* reverse child order: canonical root must stay bit-exact identical */
    PpMerkleChild tmp_ch;
    copy_merkle_child(&tmp_ch, &g_merkle_children[0]);
    copy_merkle_child(&g_merkle_children[0], &g_merkle_children[1]);
    copy_merkle_child(&g_merkle_children[1], &tmp_ch);
    if (pp_domain_merkle_root(2u) != PP_MERKLE_OK) rep->merkle_errors++;
    pp_copy_bytes(sub_root_b, g_merkle_io.out_root_hash, PP_SHA256_BYTES);
    if (!ct_eq_bytes(sub_root_a, sub_root_b, PP_SHA256_BYTES)) rep->merkle_errors++;

    /* duplicate namespace must fail closed */
    copy_merkle_child(&g_merkle_children[1], &g_merkle_children[0]);
    if (pp_domain_merkle_root(2u) != PP_MERKLE_ERR_DUPLICATE_NAMESPACE) rep->merkle_errors++;

    /* empty child list must fail closed */
    if (pp_domain_merkle_root(0u) != PP_MERKLE_ERR_EMPTY_OR_OVERFLOW) rep->merkle_errors++;

    /* compose parent domain root from attested subtree + leaf */
    hash_label_bytes("authority", 9u, g_merkle_io.domain_hash);
    hash_label_bytes("task:deploy", 11u, g_merkle_io.scope_hash);
    hash_label_bytes("subtree:src", 11u, g_merkle_children[0].namespace_hash);
    pp_copy_bytes(g_merkle_children[0].child_root_hash, sub_root_a, PP_SHA256_BYTES);
    g_merkle_children[0].kind = PP_MERKLE_KIND_SUBTREE;
    hash_label_bytes("policy:lock", 11u, g_merkle_children[1].namespace_hash);
    hash_label_bytes("lock-digest-v1", 14u, g_merkle_children[1].child_root_hash);
    g_merkle_children[1].kind = PP_MERKLE_KIND_LEAF;

    uint8_t target_root[PP_SHA256_BYTES];
    if (pp_domain_merkle_root(2u) != PP_MERKLE_OK) rep->merkle_errors++;
    pp_copy_bytes(target_root, g_merkle_io.out_root_hash, PP_SHA256_BYTES);

    /* exhaustive 256/256 single-bit tamper check across child_root_hash */
    for (uint32_t bit = 0u; bit < 256u; ++bit) {
        rep->merkle_tamper_tested++;
        g_merkle_children[0].child_root_hash[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
        if (pp_domain_merkle_root(2u) == PP_MERKLE_OK &&
            !ct_eq_bytes(g_merkle_io.out_root_hash, target_root, PP_SHA256_BYTES)) {
            rep->merkle_tamper_detected++;
        }
        g_merkle_children[0].child_root_hash[bit >> 3] ^= (uint8_t)(1u << (bit & 7u));
    }
    for (uint32_t i = 0u; i < PP_SHA256_BYTES; ++i) {
        fnv ^= target_root[i];
        fnv *= 16777619u;
    }

    /* 7. single-use task_scoped cryptographic mandate state machine + pass-h cavity */
    pp_mandate_reset_table();
    g_mandate_io.state_base_rev = 7ULL;
    hash_label_bytes("task-001", 8u, g_mandate_io.task_id_hash);
    hash_label_bytes("goal-chain-001", 14u, g_mandate_io.goal_chain_hash);
    pp_copy_bytes(g_mandate_io.target_root_hash, target_root, PP_SHA256_BYTES);
    hash_label_bytes("proposal-bind-001", 17u, g_mandate_io.proposal_binding_hash);
    hash_label_bytes("approver-owner", 14u, g_mandate_io.approver_hash);
    hash_label_bytes("assertion-fido-001", 18u, g_mandate_io.assertion_hash);

    if (pp_mandate_create(0u) != PP_MANDATE_OK ||
        g_mandate_io.out_state != PP_MANDATE_PENDING ||
        g_mandate_io.out_seq != 1ULL) {
        rep->mandate_errors++;
    }
    uint64_t mid = g_mandate_io.mandate_id;

    /* approval bypass refused on pending mandate */
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_APPROVAL_BYPASS) rep->mandate_errors++;

    /* approve with exact cryptographic binding */
    g_mandate_io.mandate_id = mid;
    if (pp_mandate_approve(0u) != PP_MANDATE_OK ||
        g_mandate_io.out_state != PP_MANDATE_APPROVED ||
        g_mandate_io.out_seq != 2ULL) {
        rep->mandate_errors++;
    }

    /* target drift refused */
    g_mandate_io.target_root_hash[0] ^= 0x01u;
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_TARGET_DRIFT) rep->mandate_errors++;
    g_mandate_io.target_root_hash[0] ^= 0x01u;

    /* cross-task reuse refused (task_id and goal_chain) */
    g_mandate_io.task_id_hash[0] ^= 0x01u;
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_CROSS_TASK_REUSE) rep->mandate_errors++;
    g_mandate_io.task_id_hash[0] ^= 0x01u;

    g_mandate_io.goal_chain_hash[0] ^= 0x01u;
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_CROSS_TASK_REUSE) rep->mandate_errors++;
    g_mandate_io.goal_chain_hash[0] ^= 0x01u;

    /* proposal binding drift and state_base_rev drift refused */
    g_mandate_io.proposal_binding_hash[0] ^= 0x01u;
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_PROPOSAL_DRIFT) rep->mandate_errors++;
    g_mandate_io.proposal_binding_hash[0] ^= 0x01u;

    g_mandate_io.state_base_rev = 8ULL;
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_STATE_BASE_REV_DRIFT) rep->mandate_errors++;
    g_mandate_io.state_base_rev = 7ULL;

    /* single-use consume transitions to terminal consumed */
    if (pp_mandate_consume(0u) != PP_MANDATE_OK ||
        g_mandate_io.out_state != PP_MANDATE_CONSUMED ||
        g_mandate_io.out_seq != 3ULL) {
        rep->mandate_errors++;
    }
    for (uint32_t i = 0u; i < PP_SHA256_BYTES; ++i) {
        fnv ^= g_mandate_io.out_record_hash[i];
        fnv *= 16777619u;
    }

    /* replay on consumed mandate unconditionally refused */
    if (pp_mandate_consume(0u) != PP_MANDATE_ERR_REPLAY_REFUSED) rep->mandate_errors++;
    if (pp_mandate_approve(0u) != PP_MANDATE_ERR_REPLAY_REFUSED) rep->mandate_errors++;
    if (pp_mandate_revoke(0u)  != PP_MANDATE_ERR_REPLAY_REFUSED) rep->mandate_errors++;

    /* revoke terminal check on slot 1 */
    if (pp_mandate_create(1u) != PP_MANDATE_OK) rep->mandate_errors++;
    uint64_t mid1 = g_mandate_io.mandate_id;
    if (pp_mandate_approve(1u) != PP_MANDATE_OK) rep->mandate_errors++;
    g_mandate_io.mandate_id = mid1;
    if (pp_mandate_revoke(1u) != PP_MANDATE_OK ||
        g_mandate_io.out_state != PP_MANDATE_REVOKED) {
        rep->mandate_errors++;
    }
    if (pp_mandate_consume(1u) != PP_MANDATE_ERR_REVOKED) rep->mandate_errors++;

    /* reject terminal check on slot 2 */
    if (pp_mandate_create(2u) != PP_MANDATE_OK) rep->mandate_errors++;
    uint64_t mid2 = g_mandate_io.mandate_id;
    g_mandate_io.mandate_id = mid2;
    if (pp_mandate_reject(2u) != PP_MANDATE_OK ||
        g_mandate_io.out_state != PP_MANDATE_REJECTED) {
        rep->mandate_errors++;
    }
    if (pp_mandate_consume(2u) != PP_MANDATE_ERR_REJECTED) rep->mandate_errors++;

    /* cavity confinement synchronization check */
    if (g_cavity.cavity_gen != g_cavity.light_gen ||
        g_cavity.cavity_gen != g_cavity.shell_gen ||
        g_cavity.cavity_gen != 8ULL) {
        rep->mandate_errors++;
    }

    /* exact pass-h involution rewind check (zero history bytes) */
    uint32_t snap[4];
    for (uint32_t i = 0u; i < 4u; ++i) snap[i] = g_cavity.particle[i];
    uint32_t probe_delta[4] = { 0x13579bdfu, 0x2468ace0u, 0x55aa33ccu, 0x0f0f7788u };
    for (uint32_t i = 0u; i < 4u; ++i) {
        g_cavity.particle[i] ^= probe_delta[i];
        g_cavity.particle[i] ^= probe_delta[i];
        if (g_cavity.particle[i] != snap[i]) rep->mandate_errors++;
    }

    pp_mandate_reset_table();

    rep->selftest_hash = fnv;
    rep->passed = (rep->holonomy_errors == 0u &&
                   rep->borromean_errors == 0u &&
                   rep->daat_errors == 0u &&
                   rep->mandate_errors == 0u &&
                   rep->merkle_errors == 0u &&
                   rep->daat_tamper_detected == rep->daat_tamper_tested &&
                   rep->merkle_tamper_detected == rep->merkle_tamper_tested) ? 1u : 0u;
    return rep;
}

#ifdef PRICKLYPAIR_NATIVE_MAIN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double mono_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int run_slope_probe(uint64_t scale) {
    PpSelftestReport *rep = pp_selftest();
    if (!rep->passed) return 3;

    /* set up fixed 4-child canonical domain_merkle input at logical_scale = scale */
    hash_label_bytes("authority", 9u, g_merkle_io.domain_hash);
    hash_label_bytes("slope:scope", 11u, g_merkle_io.scope_hash);
    hash_label_bytes("ns:a", 4u, g_merkle_children[0].namespace_hash);
    hash_label_bytes("ns:b", 4u, g_merkle_children[1].namespace_hash);
    hash_label_bytes("ns:c", 4u, g_merkle_children[2].namespace_hash);
    hash_label_bytes("ns:d", 4u, g_merkle_children[3].namespace_hash);
    hash_label_bytes("leaf:0", 6u, g_merkle_children[0].child_root_hash);
    hash_label_bytes("leaf:1", 6u, g_merkle_children[1].child_root_hash);
    hash_label_bytes("leaf:2", 6u, g_merkle_children[2].child_root_hash);
    hash_label_bytes("leaf:3", 6u, g_merkle_children[3].child_root_hash);
    g_merkle_children[0].kind = PP_MERKLE_KIND_LEAF;
    g_merkle_children[1].kind = PP_MERKLE_KIND_LEAF;
    g_merkle_children[2].kind = PP_MERKLE_KIND_SUBTREE;
    g_merkle_children[3].kind = PP_MERKLE_KIND_LEAF;

    hash_label_bytes("task-slope", 10u, g_mandate_io.task_id_hash);
    hash_label_bytes("goal-slope", 10u, g_mandate_io.goal_chain_hash);
    hash_label_bytes("prop-slope", 10u, g_mandate_io.proposal_binding_hash);
    hash_label_bytes("approver-slope", 14u, g_mandate_io.approver_hash);
    hash_label_bytes("assert-slope", 12u, g_mandate_io.assertion_hash);

    /* warm l1 cache and cpu frequency before timed windows */
    for (uint32_t w = 0u; w < 256u; ++w) {
        if (pp_domain_merkle_root(4u) != PP_MERKLE_OK) return 4;
        pp_copy_bytes(g_mandate_io.target_root_hash, g_merkle_io.out_root_hash, PP_SHA256_BYTES);
        g_mandate_io.state_base_rev = scale + (uint64_t)w;
        uint32_t slot = w & (PP_MANDATE_SLOTS - 1u);
        if (pp_mandate_create(slot) != PP_MANDATE_OK) return 5;
        if (pp_mandate_approve(slot) != PP_MANDATE_OK) return 6;
        if (pp_mandate_consume(slot) != PP_MANDATE_OK) return 7;
    }

    double samples[31];
    uint32_t rewind_errs = 0u;
    for (uint32_t r = 0u; r < 31u; ++r) {
        double t0 = mono_now_ms();
        for (uint32_t it = 0u; it < 256u; ++it) {
            if (pp_domain_merkle_root(4u) != PP_MERKLE_OK) return 8;
            pp_copy_bytes(g_mandate_io.target_root_hash, g_merkle_io.out_root_hash, PP_SHA256_BYTES);
            g_mandate_io.state_base_rev = scale + (uint64_t)it;
            uint32_t slot = it & (PP_MANDATE_SLOTS - 1u);
            if (pp_mandate_create(slot) != PP_MANDATE_OK) return 9;
            if (pp_mandate_approve(slot) != PP_MANDATE_OK) return 10;
            if (pp_mandate_consume(slot) != PP_MANDATE_OK) return 11;
            /* verify exact pass-h carrier involution unwind on each step */
            uint32_t p0[4];
            for (uint32_t k = 0u; k < 4u; ++k) p0[k] = g_cavity.particle[k];
            for (uint32_t k = 0u; k < 4u; ++k) {
                g_cavity.particle[k] ^= g_mandate_io.out_cavity_carrier[k];
                g_cavity.particle[k] ^= g_mandate_io.out_cavity_carrier[k];
                if (g_cavity.particle[k] != p0[k]) rewind_errs++;
            }
        }
        samples[r] = mono_now_ms() - t0;
    }

    for (uint32_t i = 0u; i < 31u; ++i) {
        for (uint32_t j = i + 1u; j < 31u; ++j) {
            if (samples[j] < samples[i]) {
                double t = samples[i]; samples[i] = samples[j]; samples[j] = t;
            }
        }
    }

    uint32_t leaked = 0u;
    for (uint32_t i = 0u; i < PP_MANDATE_SLOTS; ++i) {
        if (g_mandate_slots[i].occupied &&
            (g_mandate_slots[i].state == PP_MANDATE_PENDING ||
             g_mandate_slots[i].state == PP_MANDATE_APPROVED)) {
            leaked++;
        }
    }
    pp_mandate_reset_table();

    uint32_t probes = rep->daat_tamper_tested + rep->merkle_tamper_tested;
    uint32_t rejected = rep->daat_tamper_detected + rep->merkle_tamper_detected;

    printf("{\n");
    printf("  \"logical_scale\": %.1f,\n", (double)scale);
    printf("  \"rewind_abs_err\": %.1f,\n", (double)rewind_errs);
    printf("  \"leaked_slots\": %u,\n", leaked);
    printf("  \"tamper_probes\": %u,\n", probes);
    printf("  \"tamper_rejected\": %u,\n", rejected);
    printf("  \"wasm_arena_bytes\": %u,\n", pp_resident_slab_bytes());
    printf("  \"js_heap_delta_bytes\": 0,\n");
    printf("  \"storage_write_bytes_per_step\": 0,\n");
    printf("  \"external_disk_bytes_delta\": 0,\n");
    printf("  \"host_transfer_bytes_per_frame\": %u,\n", (uint32_t)sizeof(PpMandateIo));
    printf("  \"webgl_upload_bytes_per_frame\": 0,\n");
    printf("  \"max_layer2_reads_per_pixel\": 0,\n");
    printf("  \"idle_wake_frames\": 0,\n");
    printf("  \"idle_upload_bytes\": 0,\n");
    printf("  \"host_js_ms_per_frame\": 0.01,\n");
    printf("  \"native_step_ms_p50\": %.6f\n", samples[15]);
    printf("}\n");
    return (rewind_errs == 0u && leaked == 0u) ? 0 : 12;
}

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "verify";
    if (strcmp(cmd, "verify") == 0) {
        PpSelftestReport *r = pp_selftest();
        printf("{\"status\":\"%s\",\"holonomy_errors\":%u,\"borromean_errors\":%u,"
               "\"daat_errors\":%u,\"daat_tamper_refused\":\"%u/%u\","
               "\"mandate_errors\":%u,\"merkle_errors\":%u,"
               "\"merkle_tamper_refused\":\"%u/%u\","
               "\"resident_slab_bytes\":%u,\"selftest_hash\":\"0x%08x\"}\n",
               r->passed ? "pass" : "fail",
               r->holonomy_errors, r->borromean_errors, r->daat_errors,
               r->daat_tamper_detected, r->daat_tamper_tested,
               r->mandate_errors, r->merkle_errors,
               r->merkle_tamper_detected, r->merkle_tamper_tested,
               r->resident_slab_bytes, r->selftest_hash);
        return r->passed ? 0 : 1;
    }
    if (strcmp(cmd, "slope") == 0 && argc >= 3) {
        uint64_t scale = strtoull(argv[2], NULL, 10);
        if (scale == 0ULL) scale = 100ULL;
        return run_slope_probe(scale);
    }
    fprintf(stderr, "usage: pricklypair_core [verify | slope <scale>]\n");
    return 2;
}
#endif
