/*
 * CBMC Formal Verification Harness 3:
 * Proves memory safety, 32/64-bit integer overflow safety, overlap rejection,
 * 0-byte / NULL msg handling, failure-path zeroization of out and all secrets,
 * exact transcript/KDF/AAD chunking, and framing invariants for silent_core_seal.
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

typedef struct seal_stub_ctx {
    uint8_t expected_sender_suite;
    uint8_t expected_context;
    const uint8_t *expected_sender_pub;
    size_t expected_sender_pub_len;
    const uint8_t *expected_recipient_pub;
    size_t expected_recipient_pub_len;
    const uint8_t *expected_msg;
    size_t expected_msg_len;
    size_t expected_sig_len;
    size_t expected_out_needed;
    uint8_t *expected_out;

    /* Tracked secret buffer pointers */
    const void *ss_ptr;
    const void *aead_key_ptr;
    const void *digest_ptr;
    int ss_cleansed;
    int aead_key_cleansed;
    int digest_cleansed;
    int out_cleansed;

    /* Call tracking */
    int validate_called;
    int kem_called;
    int rand_called;
    int hkdf_called;
    int aead_called;
    int sha512_called;
    int sign_called;

    /* Nondeterministic failure injection at every step */
    int fail_validate;
    int fail_kem;
    int fail_rand;
    int fail_hkdf;
    int fail_aead;
    int fail_sha512;
    int fail_sign;
} seal_stub_ctx;

static seal_stub_ctx g_ctx;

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
        if (g_ctx.expected_out != NULL && buf == g_ctx.expected_out && len == g_ctx.expected_out_needed) {
            g_ctx.out_cleansed = 1;
        }
        memset(buf, 0, len);
    }
}

static silent_status stub_validate_pub(void *ctx, const uint8_t *pub, size_t pub_len) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    c->validate_called = 1;
    __CPROVER_assert(pub == c->expected_recipient_pub &&
                     pub_len == c->expected_recipient_pub_len,
                     "seal must validate recipient_pub");
    if (c->fail_validate) {
        return SILENT_ERR_BAD_KEY;
    }
    return SILENT_OK;
}

static silent_status stub_kem_encaps(void *ctx,
                                     const uint8_t *recipient_pub, size_t recipient_pub_len,
                                     uint8_t kem_ct[SILENT_KEM_CT_LEN],
                                     uint8_t ss[SILENT_SS_LEN]) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    c->kem_called = 1;
    c->ss_ptr = ss;
    __CPROVER_assert(c->validate_called == 1, "validate_pub before kem_encaps");
    __CPROVER_assert(recipient_pub == c->expected_recipient_pub &&
                     recipient_pub_len == c->expected_recipient_pub_len,
                     "kem_encaps recipient_pub");
    __CPROVER_assert(kem_ct == c->expected_out + c->expected_sig_len + SILENT_MAGIC_LEN,
                     "kem_ct offset");
    /* Write sentinel bytes even if failing */
    kem_ct[0] = 0x11u;
    kem_ct[SILENT_KEM_CT_LEN - 1u] = 0x22u;
    ss[0] = 0x33u;
    ss[SILENT_SS_LEN - 1u] = 0x44u;
    if (c->fail_kem) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_random_bytes(void *ctx, uint8_t *buf, size_t len) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    c->rand_called = 1;
    __CPROVER_assert(len == SILENT_IV_LEN, "IV length");
    __CPROVER_assert(buf == c->expected_out + c->expected_sig_len +
                            SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN,
                     "IV offset");
    buf[0] = 0x55u;
    buf[len - 1u] = 0x66u;
    if (c->fail_rand) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_hkdf_sha512(void *ctx,
                                      const uint8_t *salt, size_t salt_len,
                                      const uint8_t *ikm, size_t ikm_len,
                                      const silent_chunk *info_chunks, size_t n_info_chunks,
                                      uint8_t *out, size_t out_len) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    c->hkdf_called = 1;
    c->aead_key_ptr = out;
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
    __CPROVER_assert(info_chunks[3].data == c->expected_out + c->expected_sig_len + SILENT_MAGIC_LEN &&
                     info_chunks[3].len == SILENT_KEM_CT_LEN,
                     "kdf kem_ct exact slice");
    __CPROVER_assert(info_chunks[4].data == c->expected_recipient_pub &&
                     info_chunks[4].len == c->expected_recipient_pub_len,
                     "kdf recipient_pub");
    __CPROVER_assert(info_chunks[5].data == c->expected_sender_pub &&
                     info_chunks[5].len == c->expected_sender_pub_len,
                     "kdf sender_pub");
    {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < SILENT_DOMAIN_SALT_LEN);
        const uint8_t *exp_salt = (const uint8_t *)SILENT_DOMAIN_SALT;
        __CPROVER_assert(salt[i] == exp_salt[i], "salt bytes");
    }
    out[0] = 0x77u;
    out[out_len - 1u] = 0x88u;
    if (c->fail_hkdf) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_aead_seal(void *ctx,
                                    const uint8_t key[SILENT_AEAD_KEY_LEN],
                                    const uint8_t iv[SILENT_IV_LEN],
                                    const silent_chunk *aad_chunks, size_t n_aad_chunks,
                                    const uint8_t *pt, size_t pt_len,
                                    uint8_t *ct, uint8_t tag[SILENT_TAG_LEN]) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    const uint8_t *exp_magic  = c->expected_out + c->expected_sig_len;
    const uint8_t *exp_kem_ct = exp_magic + SILENT_MAGIC_LEN;
    const uint8_t *exp_iv     = exp_kem_ct + SILENT_KEM_CT_LEN;
    const uint8_t *exp_ct     = exp_iv + SILENT_IV_LEN;
    const uint8_t *exp_tag    = exp_ct + pt_len;
    c->aead_called = 1;
    __CPROVER_assert(key == c->aead_key_ptr, "aead uses derived key");
    __CPROVER_assert(iv == exp_iv, "aead iv exact offset in out");
    __CPROVER_assert(tag == exp_tag, "aead tag exact offset in out");
    /* Exact envelope partition invariant: [sig | magic | kem_ct | iv | ct | tag]
     * covers 100% of out[0..expected_out_needed-1] with ZERO uninitialized gap bytes! */
    __CPROVER_assert((size_t)((exp_tag + SILENT_TAG_LEN) - c->expected_out) == c->expected_out_needed,
                     "exact contiguous partition of sealed envelope with zero gap bytes");
    __CPROVER_assert(c->ss_cleansed == 1, "ss cleansed before aead_seal");
    __CPROVER_assert(n_aad_chunks == 6u, "6 AAD chunks");
    __CPROVER_assert(aad_chunks[0].len == SILENT_DOMAIN_AAD_LEN, "aad domain len");
    {
        size_t j = nondet_size_t();
        __CPROVER_assume(j < SILENT_DOMAIN_AAD_LEN);
        const uint8_t *exp_aad = (const uint8_t *)SILENT_DOMAIN_AAD;
        __CPROVER_assert(aad_chunks[0].data[j] == exp_aad[j], "aad domain bytes");
    }
    __CPROVER_assert(aad_chunks[1].data == exp_magic &&
                     aad_chunks[1].len == SILENT_MAGIC_LEN &&
                     aad_chunks[1].data[0] == (uint8_t)'S' &&
                     aad_chunks[1].data[1] == (uint8_t)'C' &&
                     aad_chunks[1].data[2] == 2u &&
                     aad_chunks[1].data[3] == c->expected_sender_suite,
                     "aad magic pointer and bytes");
    __CPROVER_assert(aad_chunks[2].len == 1u && aad_chunks[2].data[0] == c->expected_context,
                     "aad context");
    __CPROVER_assert(aad_chunks[3].data == exp_kem_ct &&
                     aad_chunks[3].len == SILENT_KEM_CT_LEN,
                     "aad kem_ct exact slice");
    __CPROVER_assert(aad_chunks[4].data == c->expected_sender_pub &&
                     aad_chunks[4].len == c->expected_sender_pub_len,
                     "aad sender_pub");
    __CPROVER_assert(aad_chunks[5].data == c->expected_recipient_pub &&
                     aad_chunks[5].len == c->expected_recipient_pub_len,
                     "aad recipient_pub");
    __CPROVER_assert(pt_len == c->expected_msg_len, "pt_len matches msg_len");
    if (pt_len == 0u) {
        __CPROVER_assert(ct == NULL, "ct NULL when pt_len == 0");
    } else {
        __CPROVER_assert(pt == c->expected_msg && ct == exp_ct,
                         "non-empty pt/ct exact offset in out");
        ct[0] = pt[0] ^ 0xAAu;
        ct[pt_len - 1u] = pt[pt_len - 1u] ^ 0x55u;
    }
    tag[0] = 0x99u;
    tag[SILENT_TAG_LEN - 1u] = 0xEEu;
    if (c->fail_aead) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_sha512(void *ctx, const silent_chunk *chunks, size_t n_chunks,
                                 uint8_t out[SILENT_DIGEST_LEN]) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    c->sha512_called = 1;
    c->digest_ptr = out;
    __CPROVER_assert(c->aead_key_cleansed == 1, "aead_key cleansed before sha512");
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
    __CPROVER_assert(chunks[5].data == c->expected_out + c->expected_sig_len &&
                     chunks[5].len == c->expected_out_needed - c->expected_sig_len,
                     "env body slice");
    out[0] = 0xABu;
    out[SILENT_DIGEST_LEN - 1u] = 0xCDu;
    if (c->fail_sha512) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static silent_status stub_sig_sign(void *ctx, uint8_t suite,
                                   const char *context_str, size_t context_str_len,
                                   const uint8_t digest[SILENT_DIGEST_LEN],
                                   uint8_t *sig, size_t sig_len) {
    seal_stub_ctx *c = (seal_stub_ctx *)ctx;
    c->sign_called = 1;
    __CPROVER_assert(suite == c->expected_sender_suite, "sig_sign suite");
    __CPROVER_assert(context_str_len == SILENT_DOMAIN_ENVELOPE_CLEN, "sig_sign ctx len");
    __CPROVER_assert(digest == c->digest_ptr, "sig_sign digest");
    __CPROVER_assert(sig == c->expected_out && sig_len == c->expected_sig_len,
                     "sig_sign buffer and len");
    {
        size_t i = nondet_size_t();
        __CPROVER_assume(i < SILENT_DOMAIN_ENVELOPE_CLEN);
        __CPROVER_assert(context_str[i] == SILENT_DOMAIN_ENVELOPE[i],
                         "sig_sign exact FIPS 204/205 context string");
    }
    sig[0] = 0xFEu;
    sig[sig_len - 1u] = 0xEDu;
    if (c->fail_sign) {
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

static void verify_seal_symbolic(void) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.fail_validate = nondet_bool();
    g_ctx.fail_kem = nondet_bool();
    g_ctx.fail_rand = nondet_bool();
    g_ctx.fail_hkdf = nondet_bool();
    g_ctx.fail_aead = nondet_bool();
    g_ctx.fail_sha512 = nondet_bool();
    g_ctx.fail_sign = nondet_bool();

    uint8_t sender_pub_buf[SILENT_MAX_PUBLIC];
    uint8_t recipient_pub_buf[SILENT_MAX_PUBLIC];
    uint8_t msg_buf[32];
    uint8_t out_buf[SILENT_MAX_OVERHEAD + 32u];

    uint8_t sender_suite = nondet_uint8();
    uint8_t recipient_suite = nondet_uint8();
    uint8_t context = nondet_uint8();
    size_t sender_pub_len = nondet_size_t();
    size_t recipient_pub_len = nondet_size_t();
    size_t msg_len = nondet_size_t();
    size_t out_cap = nondet_size_t();

    __CPROVER_assume(sender_pub_len <= sizeof(sender_pub_buf));
    __CPROVER_assume(recipient_pub_len <= sizeof(recipient_pub_buf));

    /* Include normal sizes 0..32 AND huge boundary/overflow sizes */
    int huge_msg = nondet_bool();
    if (huge_msg) {
        __CPROVER_assume(msg_len > SILENT_MAX_PLAINTEXT);
    } else {
        __CPROVER_assume(msg_len <= sizeof(msg_buf));
    }
    __CPROVER_assume(out_cap <= sizeof(out_buf));

    sender_pub_buf[0] = sender_suite;
    recipient_pub_buf[0] = recipient_suite;

    const uint8_t *sender_ptr = nondet_bool() ? sender_pub_buf : NULL;
    const uint8_t *recipient_ptr = nondet_bool() ? recipient_pub_buf : NULL;
    const uint8_t *msg_ptr = nondet_bool() ? msg_buf : NULL;
    uint8_t *out_ptr = nondet_bool() ? out_buf : NULL;

    /* Snapshot an arbitrary byte of msg_buf to verify overlap never modifies msg */
    size_t snap_idx = nondet_size_t();
    __CPROVER_assume(snap_idx < sizeof(msg_buf));
    uint8_t msg_snap = msg_buf[snap_idx];

    /* Optionally inject overlap with msg, sender_pub, or recipient_pub.
     * Place the overlapping input inside out_buf so out_cap >= overhead + msg_len
     * is satisfiable and silent_buffers_overlap() is genuinely reached for all 3 modes. */
    int overlap_mode = nondet_int();
    __CPROVER_assume(overlap_mode >= 0 && overlap_mode <= 3);
    if (overlap_mode == 1 && !huge_msg && msg_len > 0u && msg_ptr != NULL) {
        size_t off = nondet_size_t();
        __CPROVER_assume(off <= SILENT_SUITE1_OVERHEAD);
        msg_ptr = out_buf + off;
        out_ptr = out_buf;
        msg_snap = out_buf[off];
    } else if (overlap_mode == 2 && sender_ptr != NULL && sender_pub_len > 0u) {
        out_ptr = out_buf;
        out_buf[0] = sender_suite;
        sender_ptr = out_buf;
    } else if (overlap_mode == 3 && recipient_ptr != NULL && recipient_pub_len > 0u) {
        out_ptr = out_buf;
        out_buf[0] = recipient_suite;
        recipient_ptr = out_buf;
    }

    silent_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = &g_ctx;
    ops.validate_pub = nondet_bool() ? stub_validate_pub : NULL;
    ops.kem_encaps = nondet_bool() ? stub_kem_encaps : NULL;
    ops.random_bytes = nondet_bool() ? stub_random_bytes : NULL;
    ops.hkdf_sha512 = nondet_bool() ? stub_hkdf_sha512 : NULL;
    ops.sha512 = nondet_bool() ? stub_sha512 : NULL;
    ops.aead_seal = nondet_bool() ? stub_aead_seal : NULL;
    ops.sig_sign = nondet_bool() ? stub_sig_sign : NULL;
    ops.cleanse = stub_cleanse;
    const silent_ops *ops_ptr = nondet_bool() ? &ops : NULL;
    int ops_incomplete = (ops_ptr == NULL || ops.validate_pub == NULL ||
                          ops.kem_encaps == NULL || ops.random_bytes == NULL ||
                          ops.hkdf_sha512 == NULL || ops.sha512 == NULL ||
                          ops.aead_seal == NULL || ops.sig_sign == NULL);

    silent_suite_info sinfo, rinfo;
    int s_ok = (sender_ptr != NULL && sender_pub_len > 0u &&
                silent_get_suite_info(sender_suite, &sinfo) == SILENT_OK &&
                sender_pub_len == sinfo.public_len);
    int r_ok = (recipient_ptr != NULL && recipient_pub_len > 0u &&
                silent_get_suite_info(recipient_suite, &rinfo) == SILENT_OK &&
                recipient_pub_len == rinfo.public_len);

    g_ctx.expected_sender_suite = sender_suite;
    g_ctx.expected_context = context;
    g_ctx.expected_sender_pub = sender_ptr;
    g_ctx.expected_sender_pub_len = sender_pub_len;
    g_ctx.expected_recipient_pub = recipient_ptr;
    g_ctx.expected_recipient_pub_len = recipient_pub_len;
    g_ctx.expected_msg = msg_ptr;
    g_ctx.expected_msg_len = msg_len;
    g_ctx.expected_sig_len = s_ok ? sinfo.sig_len : 0u;
    g_ctx.expected_out_needed = (s_ok && !huge_msg) ? (sinfo.overhead + msg_len) : 0u;
    g_ctx.expected_out = out_ptr;

    size_t out_len = 777u;
    size_t *out_len_ptr = nondet_bool() ? &out_len : NULL;

    silent_status st = silent_core_seal(
        ops_ptr,
        sender_ptr, sender_pub_len,
        recipient_ptr, recipient_pub_len,
        context,
        msg_ptr, msg_len,
        out_ptr, out_cap, out_len_ptr);

    if (ops_incomplete || huge_msg || (msg_len > 0u && msg_ptr == NULL) ||
        out_ptr == NULL || !s_ok || !r_ok) {
        __CPROVER_assert(st != SILENT_OK, "Invalid args/keys must fail");
        __CPROVER_assert(g_ctx.kem_called == 0 && g_ctx.sign_called == 0,
                         "No crypto on invalid args");
        if (out_len_ptr != NULL) {
            __CPROVER_assert(out_len == 0u, "out_len reset on error");
        }
    } else if (out_cap < sinfo.overhead + msg_len) {
        __CPROVER_assert(st == SILENT_ERR_BUFFER_TOO_SMALL, "Small out_cap");
        __CPROVER_assert(g_ctx.kem_called == 0, "No crypto on small out_cap");
    } else if ((overlap_mode == 1 && msg_len > 0u && msg_ptr != NULL) ||
               overlap_mode == 2 || overlap_mode == 3) {
        __CPROVER_assert(st == SILENT_ERR_OVERLAP, "Any input/out overlap must return OVERLAP");
        if (overlap_mode == 1) {
            __CPROVER_assert(msg_ptr[0] == msg_snap, "Overlap rejection must NOT modify msg");
        }
        __CPROVER_assert(g_ctx.validate_called == 0 && g_ctx.kem_called == 0,
                         "No crypto on overlap");
    } else if (st == SILENT_OK) {
        size_t expected_needed = sinfo.overhead + msg_len;
        const uint8_t *magic = out_ptr + sinfo.sig_len;
        __CPROVER_assert(magic[0] == (uint8_t)'S' && magic[1] == (uint8_t)'C' &&
                         magic[2] == 2u && magic[3] == sender_suite,
                         "Exact magic at offset sig_len");
        if (out_len_ptr != NULL) {
            __CPROVER_assert(out_len == expected_needed, "Exact out_len = overhead + msg_len");
        }
        __CPROVER_assert(g_ctx.ss_cleansed == 1, "ss cleansed on success");
        __CPROVER_assert(g_ctx.aead_key_cleansed == 1, "aead_key cleansed on success");
        __CPROVER_assert(g_ctx.digest_cleansed == 1, "digest cleansed on success");
    } else if (g_ctx.validate_called) {
        /* Any failure after validation must cleanse out and all secrets touched */
        size_t expected_needed = sinfo.overhead + msg_len;
        size_t idx = nondet_size_t();
        __CPROVER_assume(idx < expected_needed);
        __CPROVER_assert(out_ptr[idx] == 0u, "Every byte of out zeroed on failure");
        __CPROVER_assert(g_ctx.out_cleansed == 1, "out cleansed via ops->cleanse");
        if (g_ctx.kem_called) {
            __CPROVER_assert(g_ctx.ss_cleansed == 1, "ss cleansed on failure");
        }
        if (g_ctx.hkdf_called) {
            __CPROVER_assert(g_ctx.aead_key_cleansed == 1, "aead_key cleansed on failure");
        }
        if (g_ctx.sha512_called) {
            __CPROVER_assert(g_ctx.digest_cleansed == 1, "digest cleansed on failure");
        }
        if (out_len_ptr != NULL) {
            __CPROVER_assert(out_len == 0u, "out_len 0 on failure");
        }
    }
}

int main(void) {
    verify_seal_symbolic();
    return 0;
}
