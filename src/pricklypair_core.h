/*
 * pricklypair_core.h - freestanding iso c11 and 0-import wasm32-simd128 abi header
 *
 * declares static linear-memory abi structs, status codes, and exported symbols for:
 *   1. signed z/2z loop-holonomy w_1 connection laplacian + 2k double-cover jacobi solver
 *   2. 3-arity da'at-20 authenticated witness frames
 *   3. 3-arity borromean triad gram determinant
 *   4. freestanding fips 180-4 sha-256 and canonical domain_merkle subtree root composition
 *   5. single-use task_scoped cryptographic mandate state machine coupled to pass-h cavity
 */

#ifndef PRICKLYPAIR_CORE_H
#define PRICKLYPAIR_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __wasm__
#define PP_EXPORT __attribute__((visibility("default")))
#else
#define PP_EXPORT
#endif

#define PP_DAAT20_BYTES           20u
#define PP_DAAT20_MAGIC           0xda02u
#define PP_DAAT20_DEFAULT_K0      0x7012cafe2026a5a5ULL
#define PP_DAAT20_DEFAULT_K1      0x9e3779b97f4a7c15ULL

#define PP_MAX_JACOBI_K           32u
#define PP_MAX_CYCLE_K            16u
#define PP_MAX_TRIAD_DIM          1024u

#define PP_SHA256_BYTES           32u
#define PP_SHA256_MAX_INPUT       4096u

#define PP_MANDATE_SLOTS          256u
#define PP_MERKLE_MAX_CHILDREN    256u
#define PP_MERKLE_KIND_LEAF       1u
#define PP_MERKLE_KIND_SUBTREE    2u
#define PP_PASS_H_VACUUM_WORD     0x3f800000u

typedef enum {
    PP_MANDATE_EMPTY    = 0u,
    PP_MANDATE_PENDING  = 1u,
    PP_MANDATE_APPROVED = 2u,
    PP_MANDATE_CONSUMED = 3u,
    PP_MANDATE_REJECTED = 4u,
    PP_MANDATE_REVOKED  = 5u
} PpMandateState;

typedef enum {
    PP_MANDATE_OK                       =  0,
    PP_MANDATE_ERR_INVALID_SLOT         = -1,
    PP_MANDATE_ERR_INVALID_STATE        = -2,
    PP_MANDATE_ERR_APPROVAL_BYPASS      = -3,
    PP_MANDATE_ERR_REPLAY_REFUSED       = -4,
    PP_MANDATE_ERR_TARGET_DRIFT         = -5,
    PP_MANDATE_ERR_CROSS_TASK_REUSE     = -6,
    PP_MANDATE_ERR_PROPOSAL_DRIFT       = -7,
    PP_MANDATE_ERR_STATE_BASE_REV_DRIFT = -8,
    PP_MANDATE_ERR_REVOKED              = -9,
    PP_MANDATE_ERR_REJECTED             = -10,
    PP_MANDATE_ERR_ZERO_DIGEST          = -11,
    PP_MANDATE_ERR_RECORD_INTEGRITY     = -12,
    PP_MANDATE_ERR_ID_MISMATCH          = -13
} PpMandateStatus;

typedef enum {
    PP_MERKLE_OK                      =  0,
    PP_MERKLE_ERR_EMPTY_OR_OVERFLOW   = -1,
    PP_MERKLE_ERR_INVALID_KIND        = -2,
    PP_MERKLE_ERR_ZERO_DIGEST         = -3,
    PP_MERKLE_ERR_DUPLICATE_NAMESPACE = -4
} PpMerkleStatus;

typedef struct {
    int32_t  status_code;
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
    int32_t  status_code;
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
    uint64_t mandate_id;
    uint64_t state_base_rev;
    uint8_t  task_id_hash[PP_SHA256_BYTES];
    uint8_t  goal_chain_hash[PP_SHA256_BYTES];
    uint8_t  target_root_hash[PP_SHA256_BYTES];
    uint8_t  proposal_binding_hash[PP_SHA256_BYTES];
    uint8_t  approver_hash[PP_SHA256_BYTES];
    uint8_t  assertion_hash[PP_SHA256_BYTES];
    uint8_t  out_record_hash[PP_SHA256_BYTES];
    uint32_t out_state;
    uint32_t out_slot;
    uint64_t out_seq;
    uint32_t out_cavity_carrier[4];
    uint64_t out_cavity_gen;
} PpMandateIo;

typedef struct {
    uint8_t  namespace_hash[PP_SHA256_BYTES];
    uint8_t  child_root_hash[PP_SHA256_BYTES];
    uint32_t kind;
    uint32_t pad;
} PpMerkleChild;

typedef struct {
    uint8_t  domain_hash[PP_SHA256_BYTES];
    uint8_t  scope_hash[PP_SHA256_BYTES];
    uint8_t  out_root_hash[PP_SHA256_BYTES];
    uint32_t out_child_count;
    int32_t  out_status;
} PpMerkleIo;

typedef struct {
    uint32_t passed;
    uint32_t holonomy_errors;
    uint32_t borromean_errors;
    uint32_t daat_errors;
    uint32_t daat_tamper_detected;
    uint32_t daat_tamper_tested;
    uint32_t selftest_hash;
    uint32_t resident_slab_bytes;
    uint32_t mandate_errors;
    uint32_t merkle_errors;
    uint32_t merkle_tamper_detected;
    uint32_t merkle_tamper_tested;
} PpSelftestReport;

_Static_assert(sizeof(PpHolonomyResult)  == 56u,  "PpHolonomyResult abi size mismatch");
_Static_assert(sizeof(PpBorromeanResult) == 56u,  "PpBorromeanResult abi size mismatch");
_Static_assert(sizeof(PpMandateIo)       == 280u, "PpMandateIo abi size mismatch");
_Static_assert(offsetof(PpMandateIo, out_record_hash)    == 208u, "PpMandateIo out_record_hash offset");
_Static_assert(offsetof(PpMandateIo, out_state)          == 240u, "PpMandateIo out_state offset");
_Static_assert(offsetof(PpMandateIo, out_slot)           == 244u, "PpMandateIo out_slot offset");
_Static_assert(offsetof(PpMandateIo, out_seq)            == 248u, "PpMandateIo out_seq offset");
_Static_assert(offsetof(PpMandateIo, out_cavity_carrier) == 256u, "PpMandateIo out_cavity_carrier offset");
_Static_assert(offsetof(PpMandateIo, out_cavity_gen)     == 272u, "PpMandateIo out_cavity_gen offset");
_Static_assert(sizeof(PpMerkleChild)     == 72u,  "PpMerkleChild abi size mismatch");
_Static_assert(offsetof(PpMerkleChild, kind)             == 64u,  "PpMerkleChild kind offset");
_Static_assert(sizeof(PpMerkleIo)        == 104u, "PpMerkleIo abi size mismatch");
_Static_assert(offsetof(PpMerkleIo, out_root_hash)       == 64u,  "PpMerkleIo out_root_hash offset");
_Static_assert(offsetof(PpMerkleIo, out_child_count)     == 96u,  "PpMerkleIo out_child_count offset");
_Static_assert(offsetof(PpMerkleIo, out_status)          == 100u, "PpMerkleIo out_status offset");
_Static_assert(sizeof(PpSelftestReport)  == 48u,  "PpSelftestReport abi size mismatch");

/* linear-memory scratchpad accessors */
PP_EXPORT double            *pp_mat_ptr(void);
PP_EXPORT double            *pp_jacobi_out_ptr(void);
PP_EXPORT int32_t           *pp_edge_signs_ptr(void);
PP_EXPORT double            *pp_edge_weights_ptr(void);
PP_EXPORT uint8_t           *pp_daat_ptr(void);
PP_EXPORT uint8_t           *pp_raw64_ptr(void);
PP_EXPORT double            *pp_triad_a_ptr(void);
PP_EXPORT double            *pp_triad_b_ptr(void);
PP_EXPORT double            *pp_triad_c_ptr(void);
PP_EXPORT uint32_t           pp_triad_max_dim(void);
PP_EXPORT PpHolonomyResult  *pp_holonomy_res_ptr(void);
PP_EXPORT PpBorromeanResult *pp_borromean_res_ptr(void);
PP_EXPORT uint8_t           *pp_sha256_in_ptr(void);
PP_EXPORT uint8_t           *pp_sha256_out_ptr(void);
PP_EXPORT uint32_t           pp_sha256_max_bytes(void);
PP_EXPORT PpMandateIo       *pp_mandate_io_ptr(void);
PP_EXPORT uint32_t           pp_mandate_capacity(void);
PP_EXPORT PpMerkleIo        *pp_merkle_io_ptr(void);
PP_EXPORT PpMerkleChild     *pp_merkle_children_ptr(void);
PP_EXPORT uint32_t           pp_merkle_max_children(void);
PP_EXPORT uint32_t           pp_resident_slab_bytes(void);

/* existing core primitives */
PP_EXPORT int32_t            pp_jacobi_min_eigenvalue(uint32_t k);
PP_EXPORT int32_t            pp_loop_holonomy(uint32_t k, uint32_t allow_double_cover);
PP_EXPORT uint64_t           pp_arx_mix64(uint64_t x, uint64_t k);
PP_EXPORT int32_t            pp_daat20_seal(uint32_t tag, uint32_t arity, uint32_t ref_id,
                                            uint32_t epoch, uint32_t rel_code, uint64_t k0, uint64_t k1);
PP_EXPORT int32_t            pp_daat20_verify(uint64_t k0, uint64_t k1, int32_t expected_arity);
PP_EXPORT int32_t            pp_borromean_normalize_raw64(void);
PP_EXPORT int32_t            pp_borromean_eval(uint32_t dim, double max_pairwise_cos2, double min_gram_det);

/* sha-256, domain_merkle, and single-use task_scoped mandate primitives */
PP_EXPORT int32_t            pp_sha256_hash(uint32_t byte_len);
PP_EXPORT int32_t            pp_domain_merkle_root(uint32_t child_count);
PP_EXPORT void               pp_mandate_reset_table(void);
PP_EXPORT int32_t            pp_mandate_create(uint32_t slot_idx);
PP_EXPORT int32_t            pp_mandate_approve(uint32_t slot_idx);
PP_EXPORT int32_t            pp_mandate_consume(uint32_t slot_idx);
PP_EXPORT int32_t            pp_mandate_revoke(uint32_t slot_idx);
PP_EXPORT int32_t            pp_mandate_reject(uint32_t slot_idx);
PP_EXPORT int32_t            pp_mandate_inspect(uint32_t slot_idx);

/* full deterministic selftest */
PP_EXPORT PpSelftestReport  *pp_selftest(void);

#endif /* PRICKLYPAIR_CORE_H */
