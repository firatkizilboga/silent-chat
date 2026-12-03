/*
 * CBMC Formal Verification Harness 4:
 * Proves memory safety, 32/64-bit integer overflow safety, verify-before-decrypt
 * enforcement, overlap rejection, 0-byte / NULL out handling, failure-path
 * zeroization of out (including after partial AEAD write) and secrets for
 * silent_core_open in src/silent_core.c.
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

typedef struct open_stub_ctx {
    uint8_t expected_sender_suite;
    uint8_t expected_context;
    const uint8_t *expected_recipient_pub;
    size_t expected_recipient_pub_len;
    const uint8_t *expected_sender_pub;
    size_t expected_sender_pub_len;
    const uint8_t *expected_env;
    size_t expected_env_len;
    size_t expected_sig_len;
    size_t expected_pt_len;
    uint8_t *expected_out;

    /* Tracked secret buffer pointers */
    const void *ss_ptr;
    const void *aead_key_ptr;
    const void *digest_ptr;
    int ss_cleansed;
    int aead_key_cleansed;
    int digest_cleansed;
    int out_cleansed;
    int cleanse_tracked;

    /* Call tracking */
    int validate_called;
    int sha512_called;
    int verify_called;
    int verify_succeeded;
    int decaps_called;
    int hkdf_called;
    int aead_called;

    /* Nondeterministic failure injection at every step */
    int fail_validate;
    int fail_sha512;
    int fail_verify;
    int fail_decaps;
    int fail_hkdf;
    int fail_aead;
} open_stub_ctx;

static open_stub_ctx g_ctx;

static void stub_cleanse(void *buf, size_t len) {
    if (buf != NULL && len > 0u) {
        if (g_ctx.ss_ptr != NULL && buf == g_ctx.ss_ptr && len == SILENT_SS_LEN) {
            g_ctx.ss_cleansed = 1;
        }
        if (g_ctx.aead_key_ptr != NULL && buf == g_ctx.aead_key_ptr && len == SILENT_AEAD_KEY_LEN) {
            g_ctx.aead_key_cleansed = 1;
        }
        if (g_ctx.digest_ptr != NULL && buf == g_ctx.digest_ptr && len == SILENT_DIGEST_LEN) {
            g_ctx.digest_cleansed = 1;
        }
        if (g_ctx.expected_out != NULL && buf == g_ctx.expected_out && len == g_ctx.expected_pt_len) {
            g_ctx.out_cleansed = 1;
        }
        memset(buf, 0, len);
    }
}

static silent_status stub_validate_pub(void *ctx, const uint8_t *pub, size_t pub_len) {
    open_stub_ctx *c = (open_stub_ctx *)ctx;
    c->validate_called = 1;
    __CPROVER_assert(pub == c->expected_sender_pub &&
                     pub_len == c->expected_sender_pub_len,
                     "open must validate sender_pub");
    if (c->fail_validate) {
        return SILENT_ERR_BAD_KEY;
    }
    return SILENT_OK;
}

static silent_status stub_sha512(void *ctx, const silent_chunk *chunks, size_t n_chunks,
                                 uint8_t out[SILENT_DIGEST_LEN]) {
    open_stub_ctx *c = (open_stub_ctx *)ctx;
    c->sha512_called = 1;
    c->digest_ptr = out;
    __CPROVER_assert(c->validate_called == 1, "validate_pub before sha512");
    __CPROVER_assert(n_chunks == 6u, "6 sig transcript chunks");
    __CPROVER_assert(chunks[0].len == SILENT_DOMAIN_ENVELOPE_ZLEN, "env domain len");
    {
        size_t j = nondet_size_t();
        __CPROVER_assume(j < SILENT_DOMAIN_ENVELOPE_ZLEN);
        const uint8_t *exp_env = (const uint8_t *)SILENT_DOMAIN_ENVELOPE;
        __CPROVER_assert(chunks[0].data[j] == exp_env[j], "env domain bytes");
    }
    __CPROVER_assert(chunks[1].len == 1u && chunks[1].data[0] == c->expected_sender_suite,
                     "env sender_suite");
    __CPROVER_assert(chunks[2].len == 1u && chunks[2].data[0] == c->expected_context,
                     "env context");
    __CPROVER_assert(chunks[3].data == c->expected_sender_pub &&
                     chunks[3].len == c->expected_sender_pub_len,
                     "env sender_pub");
    __CPROVER_assert(chunks[4].data == c->expected_recipient_pub &&
                     chunks[4].len == c->expected_recipient_pub_len,
                     "env recipient_pub");
    __CPROVER_assert(chunks[5].data == c->expected_env + c->expected_sig_len &&
                     chunks[5].len == c->expected_env_len - c->expected_sig_len,
                     "env body slice");
    out[0] = 0xABu;
    out[SILENT_DIGEST_LEN - 1u] = 0xCDu;
    if (c->fail_sha512) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_sig_verify(void *ctx, const uint8_t *pub, size_t pub_len,
                                     const char *context_str, size_t context_str_len,
                                     const uint8_t digest[SILENT_DIGEST_LEN],
                                     const uint8_t *sig, size_t sig_len) {
    open_stub_ctx *c = (open_stub_ctx *)ctx;
    c->verify_called = 1;
    __CPROVER_assert(pub == c->expected_sender_pub && pub_len == c->expected_sender_pub_len,
                     "sig_verify sender_pub");
    __CPROVER_assert(context_str_len == SILENT_DOMAIN_ENVELOPE_CLEN, "sig_verify ctx len");
    {
        size_t j = nondet_size_t();
        __CPROVER_assume(j < SILENT_DOMAIN_ENVELOPE_CLEN);
        const char *exp_ctx = SILENT_DOMAIN_ENVELOPE;
        __CPROVER_assert(context_str[j] == exp_ctx[j], "sig_verify ctx bytes");
    }
    __CPROVER_assert(digest == c->digest_ptr, "sig_verify digest");
    __CPROVER_assert(sig == c->expected_env && sig_len == c->expected_sig_len,
                     "sig_verify sig slice");
    if (c->fail_verify) {
        return SILENT_ERR_AUTH_FAILED;
    }
    c->verify_succeeded = 1;
    return SILENT_OK;
}

static silent_status stub_kem_decaps(void *ctx,
                                     const uint8_t kem_ct[SILENT_KEM_CT_LEN],
                                     uint8_t ss[SILENT_SS_LEN]) {
    open_stub_ctx *c = (open_stub_ctx *)ctx;
    c->decaps_called = 1;
    c->ss_ptr = ss;
    /* CRITICAL SECURITY INVARIANT: Verify-before-decrypt */
    __CPROVER_assert(c->verify_succeeded == 1,
                     "kem_decaps MUST NEVER be called unless sig_verify succeeded");
    if (c->cleanse_tracked) {
        __CPROVER_assert(c->digest_cleansed == 1, "digest cleansed before kem_decaps");
    }
    __CPROVER_assert(kem_ct == c->expected_env + c->expected_sig_len + SILENT_MAGIC_LEN,
                     "kem_ct offset");
    ss[0] = 0x12u;
    ss[SILENT_SS_LEN - 1u] = 0x34u;
    if (c->fail_decaps) {
        return SILENT_ERR_DECRYPT_FAILED;
    }
    return SILENT_OK;
}

static silent_status stub_hkdf_sha512(void *ctx,
                                      const uint8_t *salt, size_t salt_len,
                                      const uint8_t *ikm, size_t ikm_len,
                                      const silent_chunk *info_chunks, size_t n_info_chunks,
                                      uint8_t *out, size_t out_len) {
    open_stub_ctx *c = (open_stub_ctx *)ctx;
    c->hkdf_called = 1;
    c->aead_key_ptr = out;
    __CPROVER_assert(c->verify_succeeded == 1, "hkdf only after sig_verify");
    __CPROVER_assert(salt_len == SILENT_DOMAIN_SALT_LEN, "salt len");
    __CPROVER_assert(ikm == c->ss_ptr && ikm_len == SILENT_SS_LEN, "ikm is ss[64]");
    __CPROVER_assert(out_len == SILENT_AEAD_KEY_LEN, "aead key len 32");
    __CPROVER_assert(n_info_chunks == 6u, "6 HKDF info chunks");
    __CPROVER_assert(info_chunks[0].len == SILENT_DOMAIN_KDF_LEN, "kdf domain len");
    {
        size_t j = nondet_size_t();
        __CPROVER_assume(j < SILENT_DOMAIN_KDF_LEN);
        const uint8_t *exp_kdf = (const uint8_t *)SILENT_DOMAIN_KDF;
        __CPROVER_assert(info_chunks[0].data[j] == exp_kdf[j], "kdf domain bytes");
    }
    __CPROVER_assert(info_chunks[1].len == 1u && info_chunks[1].data[0] == c->expected_sender_suite,
                     "kdf sender_suite");
    __CPROVER_assert(info_chunks[2].len == 1u && info_chunks[2].data[0] == c->expected_context,
                     "kdf context");
    __CPROVER_assert(info_chunks[3].data == c->expected_env + c->expected_sig_len + SILENT_MAGIC_LEN &&
                     info_chunks[3].len == SILENT_KEM_CT_LEN,
                     "kdf kem_ct slice");
    __CPROVER_assert(info_chunks[4].data == c->expected_recipient_pub &&
                     info_chunks[4].len == c->expected_recipient_pub_len,
                     "kdf recipient_pub");
    __CPROVER_assert(info_chunks[5].data == c->expected_sender_pub &&
                     info_chunks[5].len == c->expected_sender_pub_len,
                     "kdf sender_pub");
    {
        size_t j = nondet_size_t();
        __CPROVER_assume(j < SILENT_DOMAIN_SALT_LEN);
        const uint8_t *exp_salt = (const uint8_t *)SILENT_DOMAIN_SALT;
        __CPROVER_assert(salt[j] == exp_salt[j], "salt bytes");
    }
    out[0] = 0x56u;
    out[out_len - 1u] = 0x78u;
    if (c->fail_hkdf) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_aead_open(void *ctx,
                                    const uint8_t key[SILENT_AEAD_KEY_LEN],
                                    const uint8_t iv[SILENT_IV_LEN],
                                    const silent_chunk *aad_chunks, size_t n_aad_chunks,
                                    const uint8_t *ct, size_t ct_len,
                                    const uint8_t tag[SILENT_TAG_LEN],
                                    uint8_t *pt) {
    open_stub_ctx *c = (open_stub_ctx *)ctx;
    const uint8_t *exp_magic  = c->expected_env + c->expected_sig_len;
    const uint8_t *exp_kem_ct = exp_magic + SILENT_MAGIC_LEN;
    const uint8_t *exp_iv     = exp_kem_ct + SILENT_KEM_CT_LEN;
    const uint8_t *exp_ct     = exp_iv + SILENT_IV_LEN;
    const uint8_t *exp_tag    = exp_ct + ct_len;
    c->aead_called = 1;
    __CPROVER_assert(c->verify_succeeded == 1,
                     "aead_open MUST NEVER be called unless sig_verify succeeded");
    __CPROVER_assert(key == c->aead_key_ptr, "aead uses derived key");
    __CPROVER_assert(iv == exp_iv, "aead_open iv exact offset in env");
    __CPROVER_assert(tag == exp_tag, "aead_open tag exact offset in env");
    __CPROVER_assert((size_t)((exp_tag + SILENT_TAG_LEN) - c->expected_env) == c->expected_env_len,
                     "aead_open exact contiguous partition of env");
    if (c->cleanse_tracked) {
        __CPROVER_assert(c->ss_cleansed == 1, "ss cleansed before aead_open");
    }
    __CPROVER_assert(n_aad_chunks == 6u, "6 AAD chunks");
    __CPROVER_assert(aad_chunks[0].len == SILENT_DOMAIN_AAD_LEN, "aad domain len");
    {
        size_t j = nondet_size_t();
        __CPROVER_assume(j < SILENT_DOMAIN_AAD_LEN);
        const uint8_t *exp_aad = (const uint8_t *)SILENT_DOMAIN_AAD;
        __CPROVER_assert(aad_chunks[0].data[j] == exp_aad[j], "aad domain bytes");
    }
    __CPROVER_assert(aad_chunks[1].data == exp_magic &&
                     aad_chunks[1].len == SILENT_MAGIC_LEN,
                     "aad magic slice");
    __CPROVER_assert(aad_chunks[2].len == 1u && aad_chunks[2].data[0] == c->expected_context,
                     "aad context");
    __CPROVER_assert(aad_chunks[3].data == exp_kem_ct &&
                     aad_chunks[3].len == SILENT_KEM_CT_LEN,
                     "aad kem_ct slice");
    __CPROVER_assert(aad_chunks[4].data == c->expected_sender_pub &&
                     aad_chunks[4].len == c->expected_sender_pub_len,
                     "aad sender_pub");
    __CPROVER_assert(aad_chunks[5].data == c->expected_recipient_pub &&
                     aad_chunks[5].len == c->expected_recipient_pub_len,
                     "aad recipient_pub");
    __CPROVER_assert(ct_len == c->expected_pt_len, "ct_len matches pt_len");
    if (ct_len == 0u) {
        __CPROVER_assert(ct == NULL && pt == NULL, "ct/pt NULL when pt_len == 0");
    } else {
        __CPROVER_assert(ct == exp_ct && pt == c->expected_out,
                         "non-empty ct exact offset in env and pt == out");
        /* Simulate OpenSSL GCM writing unauthenticated decrypted bytes BEFORE tag check! */
        pt[0] = 0xDEu;
        pt[ct_len - 1u] = 0xADu;
    }
    if (c->fail_aead) {
        return SILENT_ERR_DECRYPT_FAILED;
    }
    return SILENT_OK;
}

static void verify_open_symbolic(void) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.fail_validate = nondet_bool();
    g_ctx.fail_sha512 = nondet_bool();
    g_ctx.fail_verify = nondet_bool();
    g_ctx.fail_decaps = nondet_bool();
    g_ctx.fail_hkdf = nondet_bool();
    g_ctx.fail_aead = nondet_bool();

    uint8_t recipient_pub_buf[SILENT_MAX_PUBLIC];
    uint8_t sender_pub_buf[SILENT_MAX_PUBLIC];
    uint8_t env_buf[SILENT_MAX_OVERHEAD + 32u];
    uint8_t out_buf[32];

    uint8_t recipient_suite = nondet_uint8();
    uint8_t sender_suite = nondet_uint8();
    uint8_t context = nondet_uint8();
    size_t recipient_pub_len = nondet_size_t();
    size_t sender_pub_len = nondet_size_t();
    size_t env_len = nondet_size_t();
    size_t out_cap = nondet_size_t();

    __CPROVER_assume(recipient_pub_len <= sizeof(recipient_pub_buf));
    __CPROVER_assume(sender_pub_len <= sizeof(sender_pub_buf));
    __CPROVER_assume(out_cap <= sizeof(out_buf));

    /* Cover truncated, exact overhead (0-byte pt), normal (1..32B pt), and oversized */
    int huge_env = nondet_bool();
    if (huge_env) {
        __CPROVER_assume(env_len > SILENT_MAX_OVERHEAD + SILENT_MAX_PLAINTEXT);
    } else {
        __CPROVER_assume(env_len <= sizeof(env_buf));
    }

    recipient_pub_buf[0] = recipient_suite;
    sender_pub_buf[0] = sender_suite;

    const uint8_t *recipient_ptr = nondet_bool() ? recipient_pub_buf : NULL;
    const uint8_t *sender_ptr = nondet_bool() ? sender_pub_buf : NULL;
    const uint8_t *env_ptr = nondet_bool() ? env_buf : NULL;
    uint8_t *out_ptr = nondet_bool() ? out_buf : NULL;

    silent_suite_info rinfo, sinfo;
    int r_ok = (recipient_ptr != NULL && recipient_pub_len > 0u &&
                silent_get_suite_info(recipient_suite, &rinfo) == SILENT_OK &&
                recipient_pub_len == rinfo.public_len);
    int s_ok = (sender_ptr != NULL && sender_pub_len > 0u &&
                silent_get_suite_info(sender_suite, &sinfo) == SILENT_OK &&
                sender_pub_len == sinfo.public_len);

    /* Optionally inject valid or invalid magic when env is big enough */
    int valid_magic = 0;
    if (s_ok && !huge_env && env_ptr != NULL && env_len >= sinfo.overhead) {
        uint8_t *m = env_buf + sinfo.sig_len;
        if (nondet_bool()) {
            m[0] = (uint8_t)'S';
            m[1] = (uint8_t)'C';
            m[2] = 2u;
            m[3] = sender_suite;
        }
        valid_magic = (m[0] == (uint8_t)'S' && m[1] == (uint8_t)'C' &&
                       m[2] == 2u && m[3] == sender_suite);
    }

    /* Optionally inject overlap between out and env/sender_pub/recipient_pub */
    size_t env_snap_idx = nondet_size_t();
    __CPROVER_assume(env_snap_idx < sizeof(env_buf));
    uint8_t env_snap = env_buf[env_snap_idx];

    int overlap_mode = nondet_int();
    __CPROVER_assume(overlap_mode >= 0 && overlap_mode <= 3);
    if (overlap_mode == 1 && !huge_env && env_ptr != NULL && s_ok && env_len > sinfo.overhead) {
        size_t off = nondet_size_t();
        __CPROVER_assume(off <= sinfo.overhead);
        out_ptr = env_buf + off;
        __CPROVER_assume(out_cap <= sizeof(env_buf) - off);
        env_snap = env_buf[off];
    } else if (overlap_mode == 2 && sender_ptr != NULL && sender_pub_len > 0u) {
        out_ptr = sender_pub_buf;
        __CPROVER_assume(out_cap <= sizeof(sender_pub_buf));
    } else if (overlap_mode == 3 && recipient_ptr != NULL && recipient_pub_len > 0u) {
        out_ptr = recipient_pub_buf;
        __CPROVER_assume(out_cap <= sizeof(recipient_pub_buf));
    }

    silent_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = &g_ctx;
    ops.validate_pub = nondet_bool() ? stub_validate_pub : NULL;
    ops.kem_decaps = nondet_bool() ? stub_kem_decaps : NULL;
    ops.hkdf_sha512 = nondet_bool() ? stub_hkdf_sha512 : NULL;
    ops.sha512 = nondet_bool() ? stub_sha512 : NULL;
    ops.aead_open = nondet_bool() ? stub_aead_open : NULL;
    ops.sig_verify = nondet_bool() ? stub_sig_verify : NULL;
    /* Keep O(1) stub_cleanse in verify_open (uses __CPROVER_array_set) so CBMC
     * does not unroll volatile byte loops over 18 KB symbolic buffers and OOM. */
    ops.cleanse = stub_cleanse;
    g_ctx.cleanse_tracked = 1;
    const silent_ops *ops_ptr = nondet_bool() ? &ops : NULL;
    int ops_incomplete = (ops_ptr == NULL || ops.validate_pub == NULL ||
                          ops.kem_decaps == NULL || ops.hkdf_sha512 == NULL ||
                          ops.sha512 == NULL || ops.aead_open == NULL ||
                          ops.sig_verify == NULL);

    size_t pt_len = (s_ok && !huge_env && env_len >= sinfo.overhead) ? (env_len - sinfo.overhead) : 0u;

    g_ctx.expected_sender_suite = sender_suite;
    g_ctx.expected_context = context;
    g_ctx.expected_recipient_pub = recipient_ptr;
    g_ctx.expected_recipient_pub_len = recipient_pub_len;
    g_ctx.expected_sender_pub = sender_ptr;
    g_ctx.expected_sender_pub_len = sender_pub_len;
    g_ctx.expected_env = env_ptr;
    g_ctx.expected_env_len = env_len;
    g_ctx.expected_sig_len = s_ok ? sinfo.sig_len : 0u;
    g_ctx.expected_pt_len = pt_len;
    g_ctx.expected_out = out_ptr;

    size_t out_len = 888u;
    size_t *out_len_ptr = nondet_bool() ? &out_len : NULL;

    silent_status st = silent_core_open(
        ops_ptr,
        recipient_ptr, recipient_pub_len,
        sender_ptr, sender_pub_len,
        context,
        env_ptr, env_len,
        out_ptr, out_cap, out_len_ptr);

    /* Universal verify-before-decrypt invariant on ALL paths */
    if (!valid_magic || g_ctx.fail_validate || g_ctx.fail_sha512 || g_ctx.fail_verify) {
        __CPROVER_assert(g_ctx.decaps_called == 0 && g_ctx.hkdf_called == 0 && g_ctx.aead_called == 0,
                         "Invalid magic or failed auth MUST NEVER invoke decaps/hkdf/aead");
    }

    if (ops_incomplete || env_ptr == NULL || !r_ok || !s_ok || huge_env) {
        __CPROVER_assert(st != SILENT_OK, "Invalid args/keys/oversized must fail");
        __CPROVER_assert(g_ctx.decaps_called == 0 && g_ctx.aead_called == 0,
                         "No decryption on invalid args");
    } else if (env_len < sinfo.overhead) {
        __CPROVER_assert(st == SILENT_ERR_AUTH_FAILED, "Truncated env returns AUTH_FAILED");
        __CPROVER_assert(g_ctx.validate_called == 0 && g_ctx.decaps_called == 0,
                         "No crypto on truncated env");
    } else if (pt_len > 0u && out_ptr == NULL) {
        __CPROVER_assert(st == SILENT_ERR_BAD_ARG, "Non-empty pt with NULL out");
    } else if (pt_len > 0u && out_cap < pt_len) {
        __CPROVER_assert(st == SILENT_ERR_BUFFER_TOO_SMALL, "Small out_cap");
    } else if (pt_len > 0u && (overlap_mode == 1 || overlap_mode == 2 || overlap_mode == 3)) {
        __CPROVER_assert(st == SILENT_ERR_OVERLAP, "Any input/out overlap must return OVERLAP");
        if (overlap_mode == 1) {
            __CPROVER_assert(out_ptr[0] == env_snap, "Overlap rejection must NOT modify env");
        }
        __CPROVER_assert(g_ctx.validate_called == 0 && g_ctx.decaps_called == 0,
                         "No crypto on overlap");
    } else if (st == SILENT_OK) {
        __CPROVER_assert(valid_magic == 1, "Success requires valid magic");
        __CPROVER_assert(g_ctx.verify_succeeded == 1, "Success requires sig_verify");
        __CPROVER_assert(g_ctx.decaps_called == 1 && g_ctx.hkdf_called == 1 && g_ctx.aead_called == 1,
                         "Success ran full open pipeline");
        if (out_len_ptr != NULL) {
            __CPROVER_assert(out_len == pt_len, "Exact out_len = env_len - overhead");
        }
        if (g_ctx.cleanse_tracked) {
            __CPROVER_assert(g_ctx.digest_cleansed == 1, "digest cleansed on success");
            __CPROVER_assert(g_ctx.ss_cleansed == 1, "ss cleansed on success");
            __CPROVER_assert(g_ctx.aead_key_cleansed == 1, "aead_key cleansed on success");
        }
    } else if (g_ctx.validate_called) {
        /* Failure after validation: out[0..pt_len-1] and all secrets MUST be cleansed. */
        if (pt_len > 0u) {
            size_t idx = nondet_size_t();
            __CPROVER_assume(idx < pt_len);
            __CPROVER_assert(out_ptr[idx] == 0u,
                             "Every byte of out MUST be zeroed on failure (even after AEAD partial write)");
            if (g_ctx.cleanse_tracked) {
                __CPROVER_assert(g_ctx.out_cleansed == 1, "out cleansed via ops->cleanse");
            }
        }
        if (g_ctx.cleanse_tracked) {
            if (g_ctx.sha512_called) {
                __CPROVER_assert(g_ctx.digest_cleansed == 1, "digest cleansed on failure");
            }
            if (g_ctx.decaps_called) {
                __CPROVER_assert(g_ctx.ss_cleansed == 1, "ss cleansed on failure");
            }
            if (g_ctx.hkdf_called) {
                __CPROVER_assert(g_ctx.aead_key_cleansed == 1, "aead_key cleansed on failure");
            }
        }
        if (out_len_ptr != NULL) {
            __CPROVER_assert(out_len == 0u, "out_len 0 on failure");
        }
    }
}

int main(void) {
    verify_open_symbolic();
    return 0;
}
