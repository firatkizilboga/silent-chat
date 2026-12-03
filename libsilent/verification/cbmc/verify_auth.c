/*
 * CBMC Formal Verification Harness 2:
 * Proves memory safety, integer overflow safety, input validation,
 * overlap rejection, failure-path cleansing, validate-before-verify,
 * and exact deterministic transcript layout for silent_core_auth_sign
 * and silent_core_auth_verify in src/silent_core.c.
 */
#include "silent_core.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern uint8_t nondet_uint8(void);
extern int nondet_int(void);
extern size_t nondet_size_t(void);
extern int nondet_bool(void);

typedef struct auth_stub_ctx {
    /* Expected inputs for transcript verification */
    uint8_t expected_suite;
    uint8_t expected_purpose;
    const uint8_t *expected_alias;
    size_t expected_alias_len;
    const uint8_t *expected_pub;
    size_t expected_pub_len;
    const uint8_t *expected_nonce;
    size_t expected_nonce_len;
    size_t expected_sig_len;
    uint8_t *tracked_sig_buf;

    /* Call counters and flags */
    int validate_called;
    int sha512_called;
    int sign_called;
    int verify_called;
    int digest_cleansed;
    int sig_cleansed;
    const void *last_digest_ptr;

    /* Nondeterministic failure injection */
    int fail_validate;
    int fail_sha512;
    int fail_sign;
    int fail_verify;
} auth_stub_ctx;

static auth_stub_ctx g_ctx;

static void stub_cleanse(void *buf, size_t len) {
    if (buf != NULL && len > 0u) {
        if (buf == g_ctx.last_digest_ptr && len == SILENT_DIGEST_LEN) {
            g_ctx.digest_cleansed = 1;
        }
        if (buf == g_ctx.tracked_sig_buf && len == g_ctx.expected_sig_len) {
            g_ctx.sig_cleansed = 1;
        }
        memset(buf, 0, len);
    }
}

static silent_status stub_validate_pub(void *ctx, const uint8_t *pub, size_t pub_len) {
    auth_stub_ctx *c = (auth_stub_ctx *)ctx;
    c->validate_called = 1;
    __CPROVER_assert(pub == c->expected_pub && pub_len == c->expected_pub_len,
                     "validate_pub receives exact pub slice");
    if (c->fail_validate) {
        return nondet_bool() ? SILENT_ERR_BAD_KEY : SILENT_ERR_BAD_SUITE;
    }
    return SILENT_OK;
}

static silent_status stub_sha512(void *ctx, const silent_chunk *chunks, size_t n_chunks,
                                 uint8_t out[SILENT_DIGEST_LEN]) {
    auth_stub_ctx *c = (auth_stub_ctx *)ctx;
    c->sha512_called = 1;
    c->last_digest_ptr = out;

    /* Exact deterministic transcript layout:
     * domain(19) || suite(1) || purpose(1) || be32(alias_len)(4) || alias
     * || pub || be32(nonce_len)(4) || nonce */
    __CPROVER_assert(n_chunks == 8u, "auth transcript must have 8 chunks");

    /* chunk 0: "SilentChat/v2/auth\0" */
    __CPROVER_assert(chunks[0].len == SILENT_DOMAIN_AUTH_ZLEN, "chunk 0 len");
    __CPROVER_assert(chunks[0].data != NULL, "chunk 0 data non-null");
    {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < SILENT_DOMAIN_AUTH_ZLEN);
        const uint8_t *dom = (const uint8_t *)SILENT_DOMAIN_AUTH;
        __CPROVER_assert(chunks[0].data[i] == dom[i],
                         "chunk 0 exact domain string with trailing NUL");
    }

    /* chunk 1: suite */
    __CPROVER_assert(chunks[1].len == 1u && chunks[1].data[0] == c->expected_suite,
                     "chunk 1 exact suite byte");

    /* chunk 2: purpose */
    __CPROVER_assert(chunks[2].len == 1u && chunks[2].data[0] == c->expected_purpose,
                     "chunk 2 exact purpose byte");

    /* chunk 3: be32(alias_len) */
    __CPROVER_assert(chunks[3].len == 4u, "chunk 3 len");
    __CPROVER_assert(chunks[3].data[0] == (uint8_t)((c->expected_alias_len >> 24) & 0xFFu) &&
                     chunks[3].data[1] == (uint8_t)((c->expected_alias_len >> 16) & 0xFFu) &&
                     chunks[3].data[2] == (uint8_t)((c->expected_alias_len >> 8) & 0xFFu) &&
                     chunks[3].data[3] == (uint8_t)(c->expected_alias_len & 0xFFu),
                     "chunk 3 exact be32(alias_len)");

    /* chunk 4: alias */
    __CPROVER_assert(chunks[4].data == c->expected_alias &&
                     chunks[4].len == c->expected_alias_len,
                     "chunk 4 exact alias");

    /* chunk 5: pub */
    __CPROVER_assert(chunks[5].data == c->expected_pub &&
                     chunks[5].len == c->expected_pub_len,
                     "chunk 5 exact pub");

    /* chunk 6: be32(nonce_len) */
    __CPROVER_assert(chunks[6].len == 4u, "chunk 6 len");
    __CPROVER_assert(chunks[6].data[0] == (uint8_t)((c->expected_nonce_len >> 24) & 0xFFu) &&
                     chunks[6].data[1] == (uint8_t)((c->expected_nonce_len >> 16) & 0xFFu) &&
                     chunks[6].data[2] == (uint8_t)((c->expected_nonce_len >> 8) & 0xFFu) &&
                     chunks[6].data[3] == (uint8_t)(c->expected_nonce_len & 0xFFu),
                     "chunk 6 exact be32(nonce_len)");

    /* chunk 7: nonce */
    __CPROVER_assert(chunks[7].data == c->expected_nonce &&
                     chunks[7].len == c->expected_nonce_len,
                     "chunk 7 exact nonce");

    /* Simulate writing digest bytes */
    out[0] = nondet_uint8();
    out[SILENT_DIGEST_LEN - 1u] = nondet_uint8();

    if (c->fail_sha512) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_sig_sign(void *ctx, uint8_t suite,
                                   const char *context_str, size_t context_str_len,
                                   const uint8_t digest[SILENT_DIGEST_LEN],
                                   uint8_t *sig, size_t sig_len) {
    auth_stub_ctx *c = (auth_stub_ctx *)ctx;
    (void)digest;
    c->sign_called = 1;
    __CPROVER_assert(suite == c->expected_suite, "sig_sign suite matches");
    __CPROVER_assert(context_str_len == SILENT_DOMAIN_AUTH_CLEN, "sig_sign context len");
    __CPROVER_assert(context_str != NULL, "sig_sign context non-null");
    {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < SILENT_DOMAIN_AUTH_CLEN);
        __CPROVER_assert(context_str[i] == SILENT_DOMAIN_AUTH[i],
                         "sig_sign exact FIPS 204/205 context string");
    }
    __CPROVER_assert(sig_len == c->expected_sig_len, "sig_sign exact sig_len");

    /* Simulate partial/full write of signature bytes even before failing */
    if (sig_len > 0u) {
        sig[0] = 0x5Au;
        sig[sig_len - 1u] = 0xA5u;
    }

    if (c->fail_sign) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_sig_verify(void *ctx, const uint8_t *pub, size_t pub_len,
                                     const char *context_str, size_t context_str_len,
                                     const uint8_t digest[SILENT_DIGEST_LEN],
                                     const uint8_t *sig, size_t sig_len) {
    auth_stub_ctx *c = (auth_stub_ctx *)ctx;
    (void)digest;
    (void)sig;
    c->verify_called = 1;
    __CPROVER_assert(c->validate_called == 1,
                     "validate_pub MUST be called before sig_verify");
    __CPROVER_assert(pub == c->expected_pub && pub_len == c->expected_pub_len,
                     "sig_verify exact pub");
    __CPROVER_assert(context_str_len == SILENT_DOMAIN_AUTH_CLEN, "sig_verify context len");
    {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < SILENT_DOMAIN_AUTH_CLEN);
        __CPROVER_assert(context_str[i] == SILENT_DOMAIN_AUTH[i],
                         "sig_verify exact FIPS 204/205 context string");
    }
    __CPROVER_assert(sig_len == c->expected_sig_len, "sig_verify exact sig_len");

    if (c->fail_verify) {
        return SILENT_ERR_AUTH_FAILED;
    }
    return SILENT_OK;
}

static void reset_ctx(void) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.fail_validate = nondet_bool();
    g_ctx.fail_sha512 = nondet_bool();
    g_ctx.fail_sign = nondet_bool();
    g_ctx.fail_verify = nondet_bool();
}

static void verify_auth_sign_symbolic(void) {
    reset_ctx();

    uint8_t pub_buf[SILENT_MAX_PUBLIC];
    uint8_t alias_buf[SILENT_MAX_ALIAS + 4u];
    uint8_t nonce_buf[SILENT_MAX_NONCE + 4u];
    uint8_t sig_buf[SILENT_MAX_SIGNATURE];

    uint8_t suite = nondet_uint8();
    uint8_t purpose = nondet_uint8();
    size_t pub_len = nondet_size_t();
    size_t alias_len = nondet_size_t();
    size_t nonce_len = nondet_size_t();
    size_t sig_cap = nondet_size_t();

    __CPROVER_assume(pub_len <= sizeof(pub_buf));
    __CPROVER_assume(alias_len <= sizeof(alias_buf));
    __CPROVER_assume(nonce_len <= sizeof(nonce_buf));
    __CPROVER_assume(sig_cap <= sizeof(sig_buf));

    pub_buf[0] = suite;

    const uint8_t *pub_ptr = nondet_bool() ? pub_buf : NULL;
    const uint8_t *alias_ptr = nondet_bool() ? alias_buf : NULL;
    const uint8_t *nonce_ptr = nondet_bool() ? nonce_buf : NULL;
    uint8_t *sig_ptr = nondet_bool() ? sig_buf : NULL;

    /* Optionally inject overlap between sig and one of pub/alias/nonce.
     * Place the input slice inside sig_buf so sig_cap >= sinfo.sig_len is
     * satisfiable and silent_buffers_overlap() is genuinely reached. */
    int inject_overlap = nondet_int();
    __CPROVER_assume(inject_overlap >= 0 && inject_overlap <= 3);
    if (inject_overlap == 1 && pub_ptr != NULL && sig_ptr != NULL) {
        sig_buf[0] = suite;
        pub_ptr = sig_buf;
    } else if (inject_overlap == 2 && alias_ptr != NULL && sig_ptr != NULL) {
        alias_ptr = sig_buf;
    } else if (inject_overlap == 3 && nonce_ptr != NULL && sig_ptr != NULL) {
        nonce_ptr = sig_buf;
    }

    silent_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = &g_ctx;
    ops.sha512 = nondet_bool() ? stub_sha512 : NULL;
    ops.sig_sign = nondet_bool() ? stub_sig_sign : NULL;
    ops.cleanse = stub_cleanse;
    const silent_ops *ops_ptr = nondet_bool() ? &ops : NULL;

    silent_suite_info sinfo;
    int valid_suite = (silent_get_suite_info(suite, &sinfo) == SILENT_OK);

    g_ctx.expected_suite = suite;
    g_ctx.expected_purpose = purpose;
    g_ctx.expected_alias = alias_ptr;
    g_ctx.expected_alias_len = alias_len;
    g_ctx.expected_pub = pub_ptr;
    g_ctx.expected_pub_len = pub_len;
    g_ctx.expected_nonce = nonce_ptr;
    g_ctx.expected_nonce_len = nonce_len;
    g_ctx.expected_sig_len = valid_suite ? sinfo.sig_len : 0u;
    g_ctx.tracked_sig_buf = sig_ptr;

    size_t sig_len_out = 999u;
    size_t *sig_len_ptr = nondet_bool() ? &sig_len_out : NULL;

    silent_status st = silent_core_auth_sign(
        ops_ptr, pub_ptr, pub_len, purpose,
        alias_ptr, alias_len, nonce_ptr, nonce_len,
        sig_ptr, sig_cap, sig_len_ptr);

    int bad_purpose = (purpose != (uint8_t)SILENT_AUTH_REGISTER &&
                       purpose != (uint8_t)SILENT_AUTH_LOGIN);
    int bad_alias = (alias_ptr == NULL || alias_len == 0u || alias_len > SILENT_MAX_ALIAS);
    int bad_nonce = (nonce_ptr == NULL || nonce_len == 0u || nonce_len > SILENT_MAX_NONCE);
    int bad_pub = (pub_ptr == NULL || pub_len == 0u || !valid_suite || pub_len != sinfo.public_len);

    if (ops_ptr == NULL || ops.sha512 == NULL || ops.sig_sign == NULL ||
        bad_purpose || bad_alias || bad_nonce || sig_ptr == NULL || bad_pub) {
        __CPROVER_assert(st != SILENT_OK, "Invalid args must reject");
        __CPROVER_assert(g_ctx.sign_called == 0, "Must never sign on invalid args");
        if (sig_len_ptr != NULL) {
            __CPROVER_assert(sig_len_out == 0u, "sig_len reset to 0 on error");
        }
    } else if (sig_cap < sinfo.sig_len) {
        __CPROVER_assert(st == SILENT_ERR_BUFFER_TOO_SMALL, "Small sig_cap");
        __CPROVER_assert(g_ctx.sign_called == 0, "Must never sign on small buffer");
    } else if (inject_overlap != 0) {
        __CPROVER_assert(st == SILENT_ERR_OVERLAP, "Overlap must return OVERLAP");
        __CPROVER_assert(g_ctx.sign_called == 0, "Must never sign on overlap");
    } else if (st == SILENT_OK) {
        __CPROVER_assert(g_ctx.sha512_called == 1 && g_ctx.sign_called == 1,
                         "Success requires sha512 and sig_sign");
        __CPROVER_assert(g_ctx.digest_cleansed == 1, "Digest must be cleansed on success");
        if (sig_len_ptr != NULL) {
            __CPROVER_assert(sig_len_out == sinfo.sig_len, "Exact sig_len on success");
        }
    } else {
        /* Failure inside sha512 or sig_sign: digest and sig MUST be cleansed */
        __CPROVER_assert(g_ctx.digest_cleansed == 1, "Digest must be cleansed on failure");
        __CPROVER_assert(g_ctx.sig_cleansed == 1, "sig must be cleansed on failure");
        size_t idx = nondet_size_t();
        __CPROVER_assume(idx < sinfo.sig_len);
        __CPROVER_assert(sig_ptr[idx] == 0u, "Every byte of sig zeroed on failure");
        if (sig_len_ptr != NULL) {
            __CPROVER_assert(sig_len_out == 0u, "sig_len 0 on failure");
        }
    }
}

static void verify_auth_verify_symbolic(void) {
    reset_ctx();

    uint8_t pub_buf[SILENT_MAX_PUBLIC];
    uint8_t alias_buf[SILENT_MAX_ALIAS + 4u];
    uint8_t nonce_buf[SILENT_MAX_NONCE + 4u];
    uint8_t sig_buf[SILENT_MAX_SIGNATURE + 4u];

    uint8_t suite = nondet_uint8();
    uint8_t purpose = nondet_uint8();
    size_t pub_len = nondet_size_t();
    size_t alias_len = nondet_size_t();
    size_t nonce_len = nondet_size_t();
    size_t sig_len = nondet_size_t();

    __CPROVER_assume(pub_len <= sizeof(pub_buf));
    __CPROVER_assume(alias_len <= sizeof(alias_buf));
    __CPROVER_assume(nonce_len <= sizeof(nonce_buf));
    __CPROVER_assume(sig_len <= sizeof(sig_buf));

    pub_buf[0] = suite;

    const uint8_t *pub_ptr = nondet_bool() ? pub_buf : NULL;
    const uint8_t *alias_ptr = nondet_bool() ? alias_buf : NULL;
    const uint8_t *nonce_ptr = nondet_bool() ? nonce_buf : NULL;
    const uint8_t *sig_ptr = nondet_bool() ? sig_buf : NULL;

    silent_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = &g_ctx;
    ops.validate_pub = nondet_bool() ? stub_validate_pub : NULL;
    ops.sha512 = nondet_bool() ? stub_sha512 : NULL;
    ops.sig_verify = nondet_bool() ? stub_sig_verify : NULL;
    ops.cleanse = stub_cleanse;
    const silent_ops *ops_ptr = nondet_bool() ? &ops : NULL;

    silent_suite_info sinfo;
    int valid_suite = (silent_get_suite_info(suite, &sinfo) == SILENT_OK);

    g_ctx.expected_suite = suite;
    g_ctx.expected_purpose = purpose;
    g_ctx.expected_alias = alias_ptr;
    g_ctx.expected_alias_len = alias_len;
    g_ctx.expected_pub = pub_ptr;
    g_ctx.expected_pub_len = pub_len;
    g_ctx.expected_nonce = nonce_ptr;
    g_ctx.expected_nonce_len = nonce_len;
    g_ctx.expected_sig_len = valid_suite ? sinfo.sig_len : 0u;

    silent_status st = silent_core_auth_verify(
        ops_ptr, pub_ptr, pub_len, purpose,
        alias_ptr, alias_len, nonce_ptr, nonce_len,
        sig_ptr, sig_len);

    int bad_purpose = (purpose != (uint8_t)SILENT_AUTH_REGISTER &&
                       purpose != (uint8_t)SILENT_AUTH_LOGIN);
    int bad_alias = (alias_ptr == NULL || alias_len == 0u || alias_len > SILENT_MAX_ALIAS);
    int bad_nonce = (nonce_ptr == NULL || nonce_len == 0u || nonce_len > SILENT_MAX_NONCE);
    int bad_pub = (pub_ptr == NULL || pub_len == 0u || !valid_suite || pub_len != sinfo.public_len);

    if (ops_ptr == NULL || ops.validate_pub == NULL || ops.sha512 == NULL ||
        ops.sig_verify == NULL || bad_purpose || bad_alias || bad_nonce ||
        sig_ptr == NULL || bad_pub) {
        __CPROVER_assert(st != SILENT_OK, "Invalid args must reject");
        __CPROVER_assert(g_ctx.verify_called == 0, "Must never verify on invalid args");
    } else if (g_ctx.fail_validate) {
        __CPROVER_assert(st != SILENT_OK, "validate_pub failure must reject");
        __CPROVER_assert(g_ctx.sha512_called == 0 && g_ctx.verify_called == 0,
                         "Must never hash or verify if validate_pub fails");
    } else if (sig_len != sinfo.sig_len) {
        __CPROVER_assert(st == SILENT_ERR_AUTH_FAILED, "Wrong sig_len must fail auth");
        __CPROVER_assert(g_ctx.verify_called == 0, "Must not call sig_verify on wrong sig_len");
    } else {
        __CPROVER_assert(g_ctx.validate_called == 1 && g_ctx.sha512_called == 1,
                         "Valid inputs must validate and hash");
        __CPROVER_assert(g_ctx.digest_cleansed == 1,
                         "Digest must always be cleansed after sha512");
        if (g_ctx.fail_sha512) {
            __CPROVER_assert(st == SILENT_ERR_CRYPTO && g_ctx.verify_called == 0,
                             "sha512 failure stops before sig_verify");
        } else if (g_ctx.fail_verify) {
            __CPROVER_assert(st == SILENT_ERR_AUTH_FAILED, "sig_verify failure returns AUTH_FAILED");
        } else {
            __CPROVER_assert(st == SILENT_OK, "All-ok path succeeds");
        }
    }
}

int main(void) {
    verify_auth_sign_symbolic();
    verify_auth_verify_symbolic();
    return 0;
}
