/*
 * CBMC Formal Verification Harness 5:
 * Proves functional roundtrip correctness, immediate forgery detection via
 * SHA-512 transcript hashes (verify-before-decrypt), and defense-in-depth
 * KDF/AAD tamper rejection for silent_core_seal -> silent_core_open.
 *
 * Proves:
 *  1. Exact plaintext recovery for both suites (1 & 2, incl. cross-suite),
 *     arbitrary context (0..255), and 0..4-byte symbolic plaintexts (incl. NULL).
 *  2. Immediate forgery detection (verify-before-decrypt): mutating ANY byte in
 *     context, magic, sender_pub, recipient_pub, sig, kem_ct, iv, ct, or tag
 *     alters the SHA-512 transcript digest (or magic/pub validation) and fails
 *     BEFORE kem_decaps, hkdf_sha512, or aead_open is EVER invoked.
 *  3. Defense-in-depth: even if sig_verify were bypassed, mutating context,
 *     kem_ct, iv, ct, tag, sender_pub, or recipient_pub STILL fails in
 *     aead_open (via KDF/AAD binding) and cleanses out.
 */
#include "silent_core.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern uint8_t nondet_uint8(void);
extern int nondet_int(void);
extern int nondet_bool(void);
extern size_t nondet_size_t(void);

#define MAX_RT_MSG 4u

typedef struct rt_state {
    int in_open;
    int bypass_sig;

    /* Call counters for verify-before-decrypt proof */
    int decaps_called;
    int hkdf_open_called;
    int aead_open_called;
    int open_digest_changed;

    /* Single universally-quantified witness offset per field */
    size_t w_sp;
    size_t w_rp;
    size_t w_body;
    size_t w_sig;
    size_t w_kem;
    size_t w_iv;
    size_t w_ct;
    size_t w_tag;

    size_t  sp_len;
    uint8_t sp_w;
    size_t  rp_len;
    uint8_t rp_w;
    size_t  body_len;
    uint8_t body_w;
    size_t  sig_len;
    uint8_t sig_w;

    uint8_t kem_w;
    uint8_t iv_w;
    uint8_t tag_w;

    uint8_t ss_val;
    uint8_t key_val;
    uint8_t digest_val;

    uint8_t kdf_suite;
    uint8_t kdf_ctx;
    uint8_t aad_magic[SILENT_MAGIC_LEN];
    uint8_t aad_ctx;
    uint8_t sig_suite;
    uint8_t sig_ctx;

    size_t  pt_len;
    uint8_t ct_bytes[MAX_RT_MSG];
} rt_state;

static void rt_cleanse(void *buf, size_t len) {
    if (buf != NULL && len > 0u) {
        memset(buf, 0, len);
    }
}

static silent_status rt_validate_pub(void *ctx, const uint8_t *pub, size_t pub_len) {
    silent_suite_info info;
    (void)ctx;
    if (pub == NULL || pub_len == 0u) {
        return SILENT_ERR_BAD_ARG;
    }
    if (silent_get_suite_info(pub[0], &info) != SILENT_OK) {
        return SILENT_ERR_BAD_SUITE;
    }
    if (pub_len != info.public_len) {
        return SILENT_ERR_BAD_KEY;
    }
    return SILENT_OK;
}

static silent_status rt_kem_encaps(void *ctx,
                                   const uint8_t *recipient_pub, size_t recipient_pub_len,
                                   uint8_t kem_ct[SILENT_KEM_CT_LEN],
                                   uint8_t ss[SILENT_SS_LEN]) {
    rt_state *s = (rt_state *)ctx;
    (void)recipient_pub;
    (void)recipient_pub_len;
    kem_ct[s->w_kem] = 0x22u;
    s->kem_w = 0x22u;
    ss[0] = 0x41u;
    s->ss_val = 0x41u;
    return SILENT_OK;
}

static silent_status rt_kem_decaps(void *ctx,
                                   const uint8_t kem_ct[SILENT_KEM_CT_LEN],
                                   uint8_t ss[SILENT_SS_LEN]) {
    rt_state *s = (rt_state *)ctx;
    s->decaps_called = 1;
    if (kem_ct[s->w_kem] == s->kem_w) {
        ss[0] = s->ss_val;
    } else {
        /* Model ML-KEM implicit rejection: pseudorandom fallback secret */
        ss[0] = (uint8_t)(s->ss_val ^ 0xFFu);
    }
    return SILENT_OK;
}

static silent_status rt_random_bytes(void *ctx, uint8_t *buf, size_t len) {
    rt_state *s = (rt_state *)ctx;
    (void)len;
    buf[s->w_iv] = 0x52u;
    s->iv_w = 0x52u;
    return SILENT_OK;
}

static silent_status rt_hkdf(void *ctx,
                             const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             const silent_chunk *info, size_t n_info,
                             uint8_t *out, size_t out_len) {
    rt_state *s = (rt_state *)ctx;
    (void)salt;
    (void)salt_len;
    (void)out_len;
    __CPROVER_assert(n_info == 6u, "hkdf 6 chunks");
    if (!s->in_open) {
        s->kdf_suite = info[1].data[0];
        s->kdf_ctx   = info[2].data[0];
        out[0] = 0x61u;
        s->key_val = 0x61u;
        return SILENT_OK;
    }
    s->hkdf_open_called = 1;
    int eq = (ikm_len == SILENT_SS_LEN) &&
             (ikm[0] == s->ss_val) &&
             (info[1].data[0] == s->kdf_suite) &&
             (info[2].data[0] == s->kdf_ctx) &&
             (info[3].len == SILENT_KEM_CT_LEN && info[3].data[s->w_kem] == s->kem_w) &&
             (info[4].len == s->rp_len && info[4].data[s->w_rp] == s->rp_w) &&
             (info[5].len == s->sp_len && info[5].data[s->w_sp] == s->sp_w);
    out[0] = eq ? s->key_val : (uint8_t)(s->key_val ^ 0xFFu);
    return SILENT_OK;
}

static silent_status rt_aead_seal(void *ctx,
                                  const uint8_t key[SILENT_AEAD_KEY_LEN],
                                  const uint8_t iv[SILENT_IV_LEN],
                                  const silent_chunk *aad, size_t n_aad,
                                  const uint8_t *pt, size_t pt_len,
                                  uint8_t *ct, uint8_t tag[SILENT_TAG_LEN]) {
    rt_state *s = (rt_state *)ctx;
    size_t i;
    __CPROVER_assert(n_aad == 6u, "seal aead 6 chunks");
    s->aad_magic[0] = aad[1].data[0];
    s->aad_magic[1] = aad[1].data[1];
    s->aad_magic[2] = aad[1].data[2];
    s->aad_magic[3] = aad[1].data[3];
    s->aad_ctx = aad[2].data[0];
    s->pt_len = pt_len;
    for (i = 0u; i < MAX_RT_MSG; ++i) {
        if (i < pt_len) {
            ct[i] = (uint8_t)(pt[i] ^ key[0] ^ iv[s->w_iv] ^ (uint8_t)i);
            s->ct_bytes[i] = ct[i];
        }
    }
    tag[s->w_tag] = 0x72u;
    s->tag_w = 0x72u;
    return SILENT_OK;
}

static silent_status rt_aead_open(void *ctx,
                                  const uint8_t key[SILENT_AEAD_KEY_LEN],
                                  const uint8_t iv[SILENT_IV_LEN],
                                  const silent_chunk *aad, size_t n_aad,
                                  const uint8_t *ct, size_t ct_len,
                                  const uint8_t tag[SILENT_TAG_LEN],
                                  uint8_t *pt) {
    rt_state *s = (rt_state *)ctx;
    size_t i;
    s->aead_open_called = 1;
    __CPROVER_assert(n_aad == 6u, "open aead 6 chunks");

    int eq = (key[0] == s->key_val) &&
             (iv[s->w_iv] == s->iv_w) &&
             (aad[1].data[0] == s->aad_magic[0]) &&
             (aad[1].data[1] == s->aad_magic[1]) &&
             (aad[1].data[2] == s->aad_magic[2]) &&
             (aad[1].data[3] == s->aad_magic[3]) &&
             (aad[2].data[0] == s->aad_ctx) &&
             (aad[3].len == SILENT_KEM_CT_LEN && aad[3].data[s->w_kem] == s->kem_w) &&
             (aad[4].len == s->sp_len && aad[4].data[s->w_sp] == s->sp_w) &&
             (aad[5].len == s->rp_len && aad[5].data[s->w_rp] == s->rp_w) &&
             (ct_len == s->pt_len) &&
             (tag[s->w_tag] == s->tag_w);
    if (eq && ct_len > 0u) {
        if (ct[s->w_ct] != s->ct_bytes[s->w_ct]) {
            eq = 0;
        }
    }

    if (!eq) {
        if (ct_len > 0u) {
            pt[0] = 0xBEu; /* simulate unauthenticated output before tag fail */
        }
        return SILENT_ERR_DECRYPT_FAILED;
    }
    for (i = 0u; i < MAX_RT_MSG; ++i) {
        if (i < ct_len) {
            pt[i] = (uint8_t)(ct[i] ^ key[0] ^ iv[s->w_iv] ^ (uint8_t)i);
        }
    }
    return SILENT_OK;
}

static silent_status rt_sha512(void *ctx, const silent_chunk *chunks, size_t n_chunks,
                               uint8_t out[SILENT_DIGEST_LEN]) {
    rt_state *s = (rt_state *)ctx;
    __CPROVER_assert(n_chunks == 6u, "sha512 6 chunks");
    if (!s->in_open) {
        s->sig_suite = chunks[1].data[0];
        s->sig_ctx   = chunks[2].data[0];
        s->body_len  = chunks[5].len;
        s->body_w    = chunks[5].data[s->w_body];
        out[0] = 0x81u;
        s->digest_val = 0x81u;
        return SILENT_OK;
    }
    int eq = (chunks[0].len == SILENT_DOMAIN_ENVELOPE_ZLEN) &&
             (chunks[1].len == 1u && chunks[1].data[0] == s->sig_suite) &&
             (chunks[2].len == 1u && chunks[2].data[0] == s->sig_ctx) &&
             (chunks[3].len == s->sp_len && chunks[3].data[s->w_sp] == s->sp_w) &&
             (chunks[4].len == s->rp_len && chunks[4].data[s->w_rp] == s->rp_w) &&
             (chunks[5].len == s->body_len && chunks[5].data[s->w_body] == s->body_w);
    if (eq) {
        out[0] = s->digest_val;
    } else {
        s->open_digest_changed = 1;
        out[0] = (uint8_t)(s->digest_val ^ 0xFFu);
    }
    return SILENT_OK;
}

static silent_status rt_sig_sign(void *ctx, uint8_t suite,
                                 const char *context_str, size_t context_str_len,
                                 const uint8_t digest[SILENT_DIGEST_LEN],
                                 uint8_t *sig, size_t sig_len) {
    rt_state *s = (rt_state *)ctx;
    (void)suite;
    (void)context_str;
    (void)context_str_len;
    (void)digest;
    sig[s->w_sig] = 0x92u;
    s->sig_len = sig_len;
    s->sig_w = 0x92u;
    return SILENT_OK;
}

static silent_status rt_sig_verify(void *ctx, const uint8_t *pub, size_t pub_len,
                                   const char *context_str, size_t context_str_len,
                                   const uint8_t digest[SILENT_DIGEST_LEN],
                                   const uint8_t *sig, size_t sig_len) {
    rt_state *s = (rt_state *)ctx;
    (void)context_str;
    if (s->bypass_sig) {
        return SILENT_OK;
    }
    if (context_str_len != SILENT_DOMAIN_ENVELOPE_CLEN) {
        return SILENT_ERR_AUTH_FAILED;
    }
    if (pub_len != s->sp_len || pub[s->w_sp] != s->sp_w) {
        return SILENT_ERR_AUTH_FAILED;
    }
    if (digest[0] != s->digest_val) {
        return SILENT_ERR_AUTH_FAILED;
    }
    if (sig_len != s->sig_len || sig[s->w_sig] != s->sig_w) {
        return SILENT_ERR_AUTH_FAILED;
    }
    return SILENT_OK;
}

int main(void) {
    rt_state rt;
    memset(&rt, 0, sizeof(rt));

    uint8_t sender_suite = nondet_uint8();
    uint8_t recipient_suite = nondet_uint8();
    __CPROVER_assume(sender_suite == (uint8_t)SILENT_SUITE_HYBRID_MLDSA ||
                     sender_suite == (uint8_t)SILENT_SUITE_HYBRID_SLHDSA);
    __CPROVER_assume(recipient_suite == (uint8_t)SILENT_SUITE_HYBRID_MLDSA ||
                     recipient_suite == (uint8_t)SILENT_SUITE_HYBRID_SLHDSA);

    silent_suite_info sinfo, rinfo;
    silent_get_suite_info(sender_suite, &sinfo);
    silent_get_suite_info(recipient_suite, &rinfo);

    uint8_t sender_pub[SILENT_MAX_PUBLIC];
    uint8_t recipient_pub[SILENT_MAX_PUBLIC];
    uint8_t env_buf[SILENT_MAX_OVERHEAD + MAX_RT_MSG];
    sender_pub[0] = sender_suite;
    recipient_pub[0] = recipient_suite;

    uint8_t context = nondet_uint8();
    size_t msg_len = nondet_size_t();
    __CPROVER_assume(msg_len <= MAX_RT_MSG);
    uint8_t msg[MAX_RT_MSG];
    const uint8_t *msg_ptr = (msg_len == 0u && nondet_bool()) ? NULL : msg;

    /* 0 = clean roundtrip, 1..9 = tamper each protocol field */
    int mode = nondet_int();
    __CPROVER_assume(mode >= 0 && mode <= 9);

    /* Optionally test defense-in-depth (bypass_sig=1 for non-sig/non-magic tampers) */
    int defense_in_depth = nondet_bool();
    if (defense_in_depth) {
        __CPROVER_assume(mode == 1 || mode == 3 || mode == 4 ||
                         mode == 6 || mode == 7 || mode == 8 || mode == 9);
    }

    rt.w_sp = nondet_size_t();
    __CPROVER_assume(rt.w_sp < sinfo.public_len);
    rt.w_rp = nondet_size_t();
    __CPROVER_assume(rt.w_rp < rinfo.public_len);
    rt.w_sig = nondet_size_t();
    __CPROVER_assume(rt.w_sig < sinfo.sig_len);
    rt.w_kem = nondet_size_t();
    __CPROVER_assume(rt.w_kem < SILENT_KEM_CT_LEN);
    rt.w_iv = nondet_size_t();
    __CPROVER_assume(rt.w_iv < SILENT_IV_LEN);
    rt.w_tag = nondet_size_t();
    __CPROVER_assume(rt.w_tag < SILENT_TAG_LEN);
    rt.w_ct = nondet_size_t();
    __CPROVER_assume(msg_len == 0u ? (rt.w_ct == 0u) : (rt.w_ct < msg_len));

    size_t moff = nondet_size_t();
    __CPROVER_assume(moff < SILENT_MAGIC_LEN);

    size_t body_len = (sinfo.overhead - sinfo.sig_len) + msg_len;
    if (mode == 2) {
        rt.w_body = moff;
    } else if (mode == 6) {
        rt.w_body = SILENT_MAGIC_LEN + rt.w_kem;
    } else if (mode == 7) {
        rt.w_body = SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN + rt.w_iv;
    } else if (mode == 8) {
        __CPROVER_assume(msg_len > 0u);
        rt.w_body = SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN + SILENT_IV_LEN + rt.w_ct;
    } else if (mode == 9) {
        rt.w_body = SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN + SILENT_IV_LEN + msg_len + rt.w_tag;
    } else {
        rt.w_body = 0u;
    }
    __CPROVER_assume(rt.w_body < body_len);

    rt.sp_len = sinfo.public_len;
    rt.sp_w   = sender_pub[rt.w_sp];
    rt.rp_len = rinfo.public_len;
    rt.rp_w   = recipient_pub[rt.w_rp];

    silent_ops ops;
    ops.ctx = &rt;
    ops.validate_pub = rt_validate_pub;
    ops.kem_encaps = rt_kem_encaps;
    ops.kem_decaps = rt_kem_decaps;
    ops.random_bytes = rt_random_bytes;
    ops.hkdf_sha512 = rt_hkdf;
    ops.sha512 = rt_sha512;
    ops.aead_seal = rt_aead_seal;
    ops.aead_open = rt_aead_open;
    ops.sig_sign = rt_sig_sign;
    ops.sig_verify = rt_sig_verify;
    ops.cleanse = rt_cleanse;

    size_t env_len = 0u;
    silent_status st = silent_core_seal(
        &ops,
        sender_pub, sinfo.public_len,
        recipient_pub, rinfo.public_len,
        context,
        msg_ptr, msg_len,
        env_buf, sizeof(env_buf), &env_len);

    __CPROVER_assert(st == SILENT_OK, "Seal must succeed");
    __CPROVER_assert(env_len == sinfo.overhead + msg_len, "Seal exact env_len");

    /* Mutate in-place according to tamper mode */
    uint8_t open_ctx = context;
    uint8_t delta = nondet_uint8();
    __CPROVER_assume(delta != 0u);

    /* In defense-in-depth mode, keep pub suite bytes valid so we reach KDF/AEAD */
    if (defense_in_depth && mode == 3) {
        __CPROVER_assume(rt.w_sp > 0u);
    }
    if (defense_in_depth && mode == 4) {
        __CPROVER_assume(rt.w_rp > 0u);
    }

    if (mode == 1) {
        open_ctx = (uint8_t)(context ^ delta);
    } else if (mode == 2) {
        env_buf[sinfo.sig_len + moff] ^= delta;
    } else if (mode == 3) {
        sender_pub[rt.w_sp] ^= delta;
    } else if (mode == 4) {
        recipient_pub[rt.w_rp] ^= delta;
    } else if (mode == 5) {
        env_buf[rt.w_sig] ^= delta;
    } else if (mode == 6) {
        env_buf[sinfo.sig_len + SILENT_MAGIC_LEN + rt.w_kem] ^= delta;
    } else if (mode == 7) {
        env_buf[sinfo.sig_len + SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN + rt.w_iv] ^= delta;
    } else if (mode == 8) {
        env_buf[sinfo.sig_len + SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN + SILENT_IV_LEN + rt.w_ct] ^= delta;
    } else if (mode == 9) {
        env_buf[sinfo.sig_len + SILENT_MAGIC_LEN + SILENT_KEM_CT_LEN + SILENT_IV_LEN + msg_len + rt.w_tag] ^= delta;
    }

    rt.in_open = 1;
    rt.bypass_sig = defense_in_depth;
    uint8_t pt_out[MAX_RT_MSG];
    size_t pt_out_len = 999u;
    uint8_t *pt_out_ptr = (msg_len == 0u && nondet_bool()) ? NULL : pt_out;

    st = silent_core_open(
        &ops,
        recipient_pub, rinfo.public_len,
        sender_pub, sinfo.public_len,
        open_ctx,
        env_buf, env_len,
        pt_out_ptr, sizeof(pt_out), &pt_out_len);

    if (mode == 0) {
        __CPROVER_assert(st == SILENT_OK, "Clean roundtrip MUST succeed");
        __CPROVER_assert(pt_out_len == msg_len, "Roundtrip exact plaintext length");
        if (msg_len > 0u) {
            size_t k = nondet_size_t();
            __CPROVER_assume(k < msg_len);
            __CPROVER_assert(pt_out[k] == msg[k], "Roundtrip recovers exact plaintext byte-for-byte");
        }
    } else if (!defense_in_depth) {
        /* Immediate forgery detection (verify-before-decrypt) */
        __CPROVER_assert(st != SILENT_OK, "Any 1-bit mutation MUST be rejected");
        __CPROVER_assert(rt.decaps_called == 0 && rt.hkdf_open_called == 0 && rt.aead_open_called == 0,
                         "Verify-before-decrypt: forgery MUST fail BEFORE kem_decaps/hkdf/aead_open");
        if (mode == 1 || mode == 6 || mode == 7 || mode == 8 || mode == 9) {
            __CPROVER_assert(rt.open_digest_changed == 1 && st == SILENT_ERR_AUTH_FAILED,
                             "Body/context tamper MUST alter SHA-512 transcript digest and return AUTH_FAILED");
        }
        if (mode == 2 || mode == 5) {
            __CPROVER_assert(st == SILENT_ERR_AUTH_FAILED,
                             "Magic or signature tamper MUST return AUTH_FAILED");
        }
        __CPROVER_assert(pt_out_len == 0u, "Rejected open sets out_len = 0");
    } else {
        /* Defense-in-depth: even with sig_verify bypassed, KDF+AAD+AEAD MUST reject and cleanse out */
        __CPROVER_assert(st == SILENT_ERR_DECRYPT_FAILED,
                         "Defense-in-depth: KDF/AAD/AEAD MUST reject tampering even if sig_verify bypassed");
        __CPROVER_assert(pt_out_len == 0u, "Rejected open sets out_len = 0");
        if (msg_len > 0u) {
            size_t k = nondet_size_t();
            __CPROVER_assume(k < msg_len);
            __CPROVER_assert(pt_out[k] == 0u, "Defense-in-depth failure MUST cleanse pt_out");
        }
    }

    return 0;
}
