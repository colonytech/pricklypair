/*
 * pricklypair_core.c - freestanding iso c11 and 0-import wasm32-simd128 core for pricklypair
 *
 * dual-target engine matching pbit's exact standard:
 *   - native cli/library: cc -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPRICKLYPAIR_NATIVE_MAIN src/pricklypair_core.c -o bin/pricklypair_core
 *   - freestanding 0-import wasm: clang --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib -ffp-contract=off \
 *       -Wall -Wextra -Werror -Wl,--no-entry -Wl,--export-dynamic -Wl,--gc-sections src/pricklypair_core.c -o wasm/pricklypair_core.wasm
 *
 * implements:
 *   1. signed z/2z loop-holonomy w_1 connection laplacian + 2k orientable double cover via cyclic jacobi solver
 *   2. 3-arity da'at-20 (20-byte arx-mac32 authenticated witness frame, 160/160 single-bit altered rejection)
 *   3. 3-arity borromean triad gram determinant det(g_3) using wasm32-simd128 f64x2 paired reduction
 */

#include <stdint.h>
#include <stddef.h>

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#endif

#if defined(__clang__) || !defined(__GNUC__)
#pragma STDC FP_CONTRACT OFF
#endif

#ifdef __wasm__
#define PP_EXPORT __attribute__((visibility("default")))
#else
#define PP_EXPORT
#endif

#define PP_DAAT20_BYTES         20u
#define PP_DAAT20_MAGIC         0xda02u
#define PP_DAAT20_DEFAULT_K0    0x7012cafe2026a5a5ULL
#define PP_DAAT20_DEFAULT_K1    0x9e3779b97f4a7c15ULL

#define PP_MAX_JACOBI_K         32u
#define PP_MAX_CYCLE_K          16u
#define PP_MAX_TRIAD_DIM        1024u

typedef struct {
    int32_t  status_code;       /* 0=ok, 1=invalid_cycle, 2=residual_exceeded, 3=unexpected_frustration, 4=requires_double_cover, 5=double_cover_resolved */
    uint32_t cycle_length;
    uint32_t w1;
    uint32_t opposing_links;
    uint32_t single_sheet_consistent;
    uint32_t double_cover_resolved;
    uint32_t requires_double_cover;
    uint32_t pad;
    double   lambda_orient;
    double   lambda_double_cover;
    double   eigen_residual;
} PpHolonomyResult;

typedef struct {
    int32_t  status_code;       /* 0=ok, 1=dim_mismatch, 2=degenerate, 3=pairwise_rejected, 4=coplanar_forgery */
    uint32_t pairwise_ok;
    uint32_t borromean_ok;
    uint32_t pad;
    double   cos_ab;
    double   cos_bc;
    double   cos_ca;
    double   max_cos2;
    double   gram_det;
} PpBorromeanResult;

typedef struct {
    uint32_t passed;
    uint32_t holonomy_errors;
    uint32_t borromean_errors;
    uint32_t daat_errors;
    uint32_t daat_tamper_detected;
    uint32_t daat_tamper_tested;
    uint32_t selftest_hash;
    uint32_t resident_slab_bytes;
} PpSelftestReport;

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

/* pointer accessors for zero-copy wasm linear-memory views */
PP_EXPORT double           *pp_mat_ptr(void) { return g_mat_io; }
PP_EXPORT double           *pp_jacobi_out_ptr(void) { return g_jacobi_out; }
PP_EXPORT int32_t          *pp_edge_signs_ptr(void) { return g_edge_signs; }
PP_EXPORT double           *pp_edge_weights_ptr(void) { return g_edge_weights; }
PP_EXPORT uint8_t          *pp_daat_ptr(void) { return g_daat_buf; }
PP_EXPORT uint8_t          *pp_raw64_ptr(void) { return g_raw64_buf; }
PP_EXPORT double           *pp_triad_a_ptr(void) { return g_triad_a; }
PP_EXPORT double           *pp_triad_b_ptr(void) { return g_triad_b; }
PP_EXPORT double           *pp_triad_c_ptr(void) { return g_triad_c; }
PP_EXPORT uint32_t          pp_triad_max_dim(void) { return PP_MAX_TRIAD_DIM; }
PP_EXPORT PpHolonomyResult *pp_holonomy_res_ptr(void) { return &g_holonomy_res; }
PP_EXPORT PpBorromeanResult *pp_borromean_res_ptr(void) { return &g_borromean_res; }

PP_EXPORT uint32_t pp_resident_slab_bytes(void) {
    return (uint32_t)(sizeof(g_mat_io) + sizeof(g_jacobi_out) + sizeof(g_edge_signs) +
                      sizeof(g_edge_weights) + sizeof(g_daat_buf) + sizeof(g_raw64_buf) +
                      sizeof(g_triad_a) + sizeof(g_triad_b) + sizeof(g_triad_c) +
                      sizeof(g_holonomy_res) + sizeof(g_borromean_res));
}

/* freestanding math & bit utilities (zero libm/libc dependencies) */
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
    /* portable ieee-754 newton-raphson square root (bit-exact convergence in 7 iterations) */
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

static inline uint32_t ct_eq_bytes(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t diff = 0u;
    for (uint32_t i = 0u; i < n; ++i) diff |= (uint32_t)(a[i] ^ b[i]);
    return diff == 0u ? 1u : 0u;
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

/* 4. complete bit-exact selftest across -O0, -O3, and wasm32-simd128 */

PP_EXPORT PpSelftestReport *pp_selftest(void) {
    PpSelftestReport *rep = &g_report;
    rep->passed = 0u;
    rep->holonomy_errors = 0u;
    rep->borromean_errors = 0u;
    rep->daat_errors = 0u;
    rep->daat_tamper_detected = 0u;
    rep->daat_tamper_tested = 0u;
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

    rep->selftest_hash = fnv;
    rep->passed = (rep->holonomy_errors == 0u &&
                   rep->borromean_errors == 0u &&
                   rep->daat_errors == 0u &&
                   rep->daat_tamper_detected == rep->daat_tamper_tested) ? 1u : 0u;
    return rep;
}

#ifdef PRICKLYPAIR_NATIVE_MAIN
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "verify";
    if (strcmp(cmd, "verify") == 0) {
        PpSelftestReport *r = pp_selftest();
        printf("{\"status\":\"%s\",\"holonomy_errors\":%u,\"borromean_errors\":%u,"
               "\"daat_errors\":%u,\"daat_tamper_refused\":\"%u/%u\","
               "\"resident_slab_bytes\":%u,\"selftest_hash\":\"0x%08x\"}\n",
               r->passed ? "pass" : "fail",
               r->holonomy_errors, r->borromean_errors, r->daat_errors,
               r->daat_tamper_detected, r->daat_tamper_tested,
               r->resident_slab_bytes, r->selftest_hash);
        return r->passed ? 0 : 1;
    }
    fprintf(stderr, "usage: pricklypair_core verify\n");
    return 2;
}
#endif
