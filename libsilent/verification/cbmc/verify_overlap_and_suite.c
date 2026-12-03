/*
 * CBMC Formal Verification Harness 1:
 * Proves silent_get_suite_info, silent_core_add_overflow,
 * silent_core_check_magic, and silent_buffers_overlap in src/silent_core.c.
 */
#include "silent_core.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern uint8_t nondet_uint8(void);
extern size_t nondet_size_t(void);
extern uintptr_t nondet_uintptr_t(void);
extern int nondet_int(void);
extern int nondet_bool(void);

static void verify_suite_info(void) {
    uint8_t suite = nondet_uint8();
    silent_suite_info info;
    silent_status st;

    /* NULL out pointer must be rejected */
    st = silent_get_suite_info(suite, NULL);
    __CPROVER_assert(st == SILENT_ERR_BAD_ARG, "NULL out must fail with BAD_ARG");

    /* Fill info with nonzero sentinel to ensure invalid suites zero it */
    info.suite = 0xAAu;
    info.secret_len = 0xAAu;
    info.public_len = 0xAAu;
    info.kem_ct_len = 0xAAu;
    info.sig_len = 0xAAu;
    info.overhead = 0xAAu;

    st = silent_get_suite_info(suite, &info);
    if (suite == (uint8_t)SILENT_SUITE_HYBRID_MLDSA) {
        __CPROVER_assert(st == SILENT_OK, "Suite 1 must succeed");
        __CPROVER_assert(info.suite == 1u, "Suite 1 id");
        __CPROVER_assert(info.secret_len == SILENT_SUITE1_SECRET, "Suite 1 secret_len");
        __CPROVER_assert(info.public_len == SILENT_SUITE1_PUBLIC, "Suite 1 public_len");
        __CPROVER_assert(info.kem_ct_len == SILENT_KEM_CT_LEN, "Suite 1 kem_ct_len");
        __CPROVER_assert(info.sig_len == SILENT_SUITE1_SIGNATURE, "Suite 1 sig_len");
        __CPROVER_assert(info.overhead == SILENT_SUITE1_OVERHEAD, "Suite 1 overhead");
        __CPROVER_assert(info.overhead == info.sig_len + SILENT_MAGIC_LEN +
                                          info.kem_ct_len + SILENT_IV_LEN + SILENT_TAG_LEN,
                         "Suite 1 overhead formula");
        __CPROVER_assert(info.secret_len <= SILENT_MAX_SECRET, "Suite 1 max secret");
        __CPROVER_assert(info.public_len <= SILENT_MAX_PUBLIC, "Suite 1 max public");
        __CPROVER_assert(info.sig_len <= SILENT_MAX_SIGNATURE, "Suite 1 max sig");
        __CPROVER_assert(info.overhead <= SILENT_MAX_OVERHEAD, "Suite 1 max overhead");
    } else if (suite == (uint8_t)SILENT_SUITE_HYBRID_SLHDSA) {
        __CPROVER_assert(st == SILENT_OK, "Suite 2 must succeed");
        __CPROVER_assert(info.suite == 2u, "Suite 2 id");
        __CPROVER_assert(info.secret_len == SILENT_SUITE2_SECRET, "Suite 2 secret_len");
        __CPROVER_assert(info.public_len == SILENT_SUITE2_PUBLIC, "Suite 2 public_len");
        __CPROVER_assert(info.kem_ct_len == SILENT_KEM_CT_LEN, "Suite 2 kem_ct_len");
        __CPROVER_assert(info.sig_len == SILENT_SUITE2_SIGNATURE, "Suite 2 sig_len");
        __CPROVER_assert(info.overhead == SILENT_SUITE2_OVERHEAD, "Suite 2 overhead");
        __CPROVER_assert(info.overhead == info.sig_len + SILENT_MAGIC_LEN +
                                          info.kem_ct_len + SILENT_IV_LEN + SILENT_TAG_LEN,
                         "Suite 2 overhead formula");
        __CPROVER_assert(info.secret_len <= SILENT_MAX_SECRET, "Suite 2 max secret");
        __CPROVER_assert(info.public_len <= SILENT_MAX_PUBLIC, "Suite 2 max public");
        __CPROVER_assert(info.sig_len <= SILENT_MAX_SIGNATURE, "Suite 2 max sig");
        __CPROVER_assert(info.overhead <= SILENT_MAX_OVERHEAD, "Suite 2 max overhead");
    } else {
        __CPROVER_assert(st == SILENT_ERR_BAD_SUITE, "Unknown suite must fail");
        __CPROVER_assert(info.suite == 0u && info.secret_len == 0u &&
                         info.public_len == 0u && info.kem_ct_len == 0u &&
                         info.sig_len == 0u && info.overhead == 0u,
                         "Unknown suite must zero out struct");
    }
}

static void verify_add_overflow(void) {
    size_t a = nondet_size_t();
    size_t b = nondet_size_t();
    size_t sum = 123u;
    const size_t max_sz = ~(size_t)0;

    __CPROVER_assert(silent_core_add_overflow(a, b, NULL) == 1,
                     "NULL sum must report overflow/error");

    int ov = silent_core_add_overflow(a, b, &sum);
    if (b > max_sz - a) {
        __CPROVER_assert(ov == 1, "Overflow must return 1");
        __CPROVER_assert(sum == 0u, "Overflow must zero sum");
    } else {
        __CPROVER_assert(ov == 0, "Non-overflow must return 0");
        __CPROVER_assert(sum == a + b, "Exact sum");
        __CPROVER_assert(sum >= a && sum >= b, "Monotonic sum");
    }
}

static void verify_check_magic(void) {
    uint8_t magic[SILENT_MAGIC_LEN];
    uint8_t expected = nondet_uint8();
    magic[0] = nondet_uint8();
    magic[1] = nondet_uint8();
    magic[2] = nondet_uint8();
    magic[3] = nondet_uint8();

    __CPROVER_assert(silent_core_check_magic(NULL, expected) == 0,
                     "NULL magic must return 0");

    int res = silent_core_check_magic(magic, expected);
    int exact = (magic[0] == (uint8_t)'S') &&
                (magic[1] == (uint8_t)'C') &&
                (magic[2] == 2u) &&
                (magic[3] == expected);
    __CPROVER_assert(res == exact, "check_magic must match exact bytes");
}

static void verify_overlap_same_object(void) {
    uint8_t buf[64];
    size_t a_off = nondet_size_t();
    size_t a_len = nondet_size_t();
    size_t b_off = nondet_size_t();
    size_t b_len = nondet_size_t();

    __CPROVER_assume(a_off <= sizeof(buf));
    __CPROVER_assume(a_len <= sizeof(buf) - a_off);
    __CPROVER_assume(b_off <= sizeof(buf));
    __CPROVER_assume(b_len <= sizeof(buf) - b_off);

    int ov = silent_buffers_overlap(buf + a_off, a_len, buf + b_off, b_len);

    int expected = (a_len > 0u) && (b_len > 0u) &&
                   (a_off < b_off + b_len) && (b_off < a_off + a_len);
    __CPROVER_assert(ov == expected,
                     "Same-object overlap must match interval intersection");

    /* Symmetry */
    __CPROVER_assert(ov == silent_buffers_overlap(buf + b_off, b_len, buf + a_off, a_len),
                     "Overlap must be symmetric");
}

static void verify_overlap_null_and_zero(void) {
    uint8_t buf[16];
    size_t len = nondet_size_t();
    __CPROVER_assert(silent_buffers_overlap(NULL, len, buf, 16u) == 0, "NULL a");
    __CPROVER_assert(silent_buffers_overlap(buf, 16u, NULL, len) == 0, "NULL b");
    __CPROVER_assert(silent_buffers_overlap(NULL, len, NULL, len) == 0, "NULL both");
    __CPROVER_assert(silent_buffers_overlap(buf, 0u, buf, 16u) == 0, "zero a_len");
    __CPROVER_assert(silent_buffers_overlap(buf, 16u, buf, 0u) == 0, "zero b_len");
}

static void verify_overlap_disjoint_objects(void) {
    uint8_t a[32];
    uint8_t b[32];
    size_t a_len = nondet_size_t();
    size_t b_len = nondet_size_t();
    __CPROVER_assume(a_len <= sizeof(a));
    __CPROVER_assume(b_len <= sizeof(b));

    __CPROVER_assert(silent_buffers_overlap(a, a_len, b, b_len) == 0,
                     "Distinct stack objects must not overlap");
}

static void verify_overlap_edge_addresses(void) {
    /* Verify arbitrary non-wrapping uintptr_t intervals including UINTPTR_MAX */
    const uintptr_t max_addr = ~(uintptr_t)0;
    uintptr_t a_addr = nondet_uintptr_t();
    uintptr_t b_addr = nondet_uintptr_t();
    size_t a_len = nondet_size_t();
    size_t b_len = nondet_size_t();

    __CPROVER_assume(a_addr != 0u && b_addr != 0u);
    __CPROVER_assume(a_len > 0u && b_len > 0u);
    /* Non-wrapping intervals: [a_addr, a_addr + a_len - 1] <= max_addr */
    __CPROVER_assume((uintptr_t)(a_len - 1u) <= max_addr - a_addr);
    __CPROVER_assume((uintptr_t)(b_len - 1u) <= max_addr - b_addr);

    uintptr_t a_last = a_addr + (uintptr_t)(a_len - 1u);
    uintptr_t b_last = b_addr + (uintptr_t)(b_len - 1u);

    int ov = silent_buffers_overlap((const void *)a_addr, a_len,
                                    (const void *)b_addr, b_len);
    int expected = (a_addr <= b_last) && (b_addr <= a_last);
    __CPROVER_assert(ov == expected,
                     "Arbitrary non-wrapping address overlap must be exact including UINTPTR_MAX");
}

static silent_status fb_ok_validate(void *c, const uint8_t *p, size_t n) {
    (void)c; (void)p; (void)n; return SILENT_OK;
}
static silent_status fb_ok_sha512(void *c, const silent_chunk *ch, size_t n, uint8_t out[SILENT_DIGEST_LEN]) {
    (void)c; (void)ch; (void)n; out[0] = 0xAAu; out[SILENT_DIGEST_LEN - 1u] = 0xBBu; return SILENT_OK;
}
static silent_status fb_ok_sig_verify(void *c, const uint8_t *p, size_t pl, const char *cs, size_t csl,
                                      const uint8_t d[SILENT_DIGEST_LEN], const uint8_t *s, size_t sl) {
    (void)c; (void)p; (void)pl; (void)cs; (void)csl; (void)d; (void)s; (void)sl; return SILENT_OK;
}
static silent_status fb_ok_decaps(void *c, const uint8_t ct[SILENT_KEM_CT_LEN], uint8_t ss[SILENT_SS_LEN]) {
    (void)c; (void)ct; ss[0] = 0x11u; ss[SILENT_SS_LEN - 1u] = 0x22u; return SILENT_OK;
}
static silent_status fb_ok_hkdf(void *c, const uint8_t *sa, size_t sal, const uint8_t *ik, size_t ikl,
                                const silent_chunk *inf, size_t ninf, uint8_t *o, size_t ol) {
    (void)c; (void)sa; (void)sal; (void)ik; (void)ikl; (void)inf; (void)ninf;
    o[0] = 0x33u; o[ol - 1u] = 0x44u; return SILENT_OK;
}
static silent_status fb_fail_aead_open(void *c, const uint8_t k[SILENT_AEAD_KEY_LEN], const uint8_t iv[SILENT_IV_LEN],
                                       const silent_chunk *aad, size_t naad, const uint8_t *ct, size_t ctl,
                                       const uint8_t t[SILENT_TAG_LEN], uint8_t *pt) {
    (void)c; (void)k; (void)iv; (void)aad; (void)naad; (void)ct; (void)t;
    /* Write dirty unauthenticated bytes into pt[0..ctl-1], then fail tag check */
    for (size_t i = 0u; i < ctl; ++i) {
        pt[i] = 0xFFu;
    }
    return SILENT_ERR_DECRYPT_FAILED;
}

static void verify_core_cleanse_fallback(void) {
    /* Verify silent_core.c's volatile fallback loop (ops.cleanse == NULL) on
     * bounded concrete stack buffers (8-byte plaintext + 32/64-byte secrets)
     * so CBMC proves 100% of core_cleanse with minimal SAT memory! */
    uint8_t pub[SILENT_SUITE2_PUBLIC];
    uint8_t env[SILENT_SUITE2_OVERHEAD + 8u];
    uint8_t out[8];
    size_t out_len = 99u;

    pub[0] = (uint8_t)SILENT_SUITE_HYBRID_SLHDSA;
    env[SILENT_SUITE2_SIGNATURE + 0u] = (uint8_t)'S';
    env[SILENT_SUITE2_SIGNATURE + 1u] = (uint8_t)'C';
    env[SILENT_SUITE2_SIGNATURE + 2u] = 2u;
    env[SILENT_SUITE2_SIGNATURE + 3u] = (uint8_t)SILENT_SUITE_HYBRID_SLHDSA;

    silent_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.validate_pub = fb_ok_validate;
    ops.sha512       = fb_ok_sha512;
    ops.sig_verify   = fb_ok_sig_verify;
    ops.kem_decaps   = fb_ok_decaps;
    ops.hkdf_sha512  = fb_ok_hkdf;
    ops.aead_open    = fb_fail_aead_open;
    ops.cleanse      = NULL; /* Force core_cleanse volatile loop! */

    silent_status st = silent_core_open(
        &ops, pub, sizeof(pub), pub, sizeof(pub), 1u,
        env, sizeof(env), out, sizeof(out), &out_len);
    __CPROVER_assert(st == SILENT_ERR_DECRYPT_FAILED, "Tag failure returns DECRYPT_FAILED");
    __CPROVER_assert(out_len == 0u, "out_len reset to 0");
    size_t idx = nondet_size_t();
    __CPROVER_assume(idx < sizeof(out));
    __CPROVER_assert(out[idx] == 0u,
                     "core_cleanse fallback loop zeroes every byte of dirty plaintext");
}

int main(void) {
    verify_suite_info();
    verify_add_overflow();
    verify_check_magic();
    verify_overlap_same_object();
    verify_overlap_null_and_zero();
    verify_overlap_disjoint_objects();
    verify_overlap_edge_addresses();
    verify_core_cleanse_fallback();
    return 0;
}
