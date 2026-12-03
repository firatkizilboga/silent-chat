#include "silent_core.h"
#include <string.h>

static void core_cleanse(const silent_ops *ops, void *buf, size_t len) {
    if (buf == NULL || len == 0u) {
        return;
    }
    if (ops != NULL && ops->cleanse != NULL) {
        ops->cleanse(buf, len);
    } else {
        volatile uint8_t *p = (volatile uint8_t *)buf;
        size_t i;
        for (i = 0u; i < len; ++i) {
            p[i] = 0u;
        }
    }
}

static void write_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)((v >> 24) & 0xFFu);
    out[1] = (uint8_t)((v >> 16) & 0xFFu);
    out[2] = (uint8_t)((v >> 8) & 0xFFu);
    out[3] = (uint8_t)(v & 0xFFu);
}

static int is_valid_auth_purpose(uint8_t purpose) {
    return (purpose == (uint8_t)SILENT_AUTH_REGISTER) ||
           (purpose == (uint8_t)SILENT_AUTH_LOGIN);
}

SILENT_API silent_status silent_get_suite_info(uint8_t suite,
                                               silent_suite_info *out) {
    if (out == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    if (suite == (uint8_t)SILENT_SUITE_HYBRID_MLDSA) {
        out->suite      = (uint8_t)SILENT_SUITE_HYBRID_MLDSA;
        out->secret_len = SILENT_SUITE1_SECRET;
        out->public_len = SILENT_SUITE1_PUBLIC;
        out->kem_ct_len = SILENT_KEM_CT_LEN;
        out->sig_len    = SILENT_SUITE1_SIGNATURE;
        out->overhead   = SILENT_SUITE1_OVERHEAD;
        return SILENT_OK;
    }
    if (suite == (uint8_t)SILENT_SUITE_HYBRID_SLHDSA) {
        out->suite      = (uint8_t)SILENT_SUITE_HYBRID_SLHDSA;
        out->secret_len = SILENT_SUITE2_SECRET;
        out->public_len = SILENT_SUITE2_PUBLIC;
        out->kem_ct_len = SILENT_KEM_CT_LEN;
        out->sig_len    = SILENT_SUITE2_SIGNATURE;
        out->overhead   = SILENT_SUITE2_OVERHEAD;
        return SILENT_OK;
    }
    memset(out, 0, sizeof(*out));
    return SILENT_ERR_BAD_SUITE;
}

int silent_core_add_overflow(size_t a, size_t b, size_t *sum) {
    const size_t max_size = ~(size_t)0;
    if (sum == NULL) {
        return 1;
    }
    if (b > max_size - a) {
        *sum = 0u;
        return 1;
    }
    *sum = a + b;
    return 0;
}

int silent_buffers_overlap(const void *a, size_t a_len,
                           const void *b, size_t b_len) {
    const uintptr_t max_addr = ~(uintptr_t)0;
    uintptr_t a_start, a_last, b_start, b_last;

    if (a == NULL || b == NULL || a_len == 0u || b_len == 0u) {
        return 0;
    }
    a_start = (uintptr_t)a;
    b_start = (uintptr_t)b;
    a_last = ((uintptr_t)(a_len - 1u) > max_addr - a_start)
                 ? max_addr
                 : (a_start + (uintptr_t)(a_len - 1u));
    b_last = ((uintptr_t)(b_len - 1u) > max_addr - b_start)
                 ? max_addr
                 : (b_start + (uintptr_t)(b_len - 1u));
    return (a_start <= b_last) && (b_start <= a_last);
}

int silent_core_check_magic(const uint8_t magic[SILENT_MAGIC_LEN],
                            uint8_t expected_suite) {
    uint8_t diff;
    if (magic == NULL) {
        return 0;
    }
    diff = (uint8_t)(magic[0] ^ (uint8_t)'S');
    diff |= (uint8_t)(magic[1] ^ (uint8_t)'C');
    diff |= (uint8_t)(magic[2] ^ 2u);
    diff |= (uint8_t)(magic[3] ^ expected_suite);
    return (diff == 0u) ? 1 : 0;
}

static silent_status parse_pub_suite(const uint8_t *pub, size_t pub_len,
                                     silent_suite_info *info) {
    silent_status st;
    if (pub == NULL || pub_len == 0u) {
        return SILENT_ERR_BAD_ARG;
    }
    st = silent_get_suite_info(pub[0], info);
    if (st != SILENT_OK) {
        return st;
    }
    if (pub_len != info->public_len) {
        return SILENT_ERR_BAD_KEY;
    }
    return SILENT_OK;
}

silent_status silent_core_auth_sign(
    const silent_ops *ops,
    const uint8_t *pub, size_t pub_len,
    uint8_t purpose,
    const uint8_t *alias, size_t alias_len,
    const uint8_t *nonce, size_t nonce_len,
    uint8_t *sig, size_t sig_cap, size_t *sig_len) {

    silent_suite_info info;
    silent_status st;
    uint8_t suite;
    uint8_t alias_len_be[4];
    uint8_t nonce_len_be[4];
    uint8_t digest[SILENT_DIGEST_LEN];
    silent_chunk chunks[8];

    if (sig_len != NULL) {
        *sig_len = 0u;
    }
    if (ops == NULL || ops->sha512 == NULL || ops->sig_sign == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    if (!is_valid_auth_purpose(purpose)) {
        return SILENT_ERR_BAD_ARG;
    }
    if (alias == NULL || alias_len == 0u || alias_len > SILENT_MAX_ALIAS) {
        return SILENT_ERR_BAD_ARG;
    }
    if (nonce == NULL || nonce_len == 0u || nonce_len > SILENT_MAX_NONCE) {
        return SILENT_ERR_BAD_ARG;
    }
    if (sig == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    st = parse_pub_suite(pub, pub_len, &info);
    if (st != SILENT_OK) {
        return st;
    }
    if (sig_cap < info.sig_len) {
        return SILENT_ERR_BUFFER_TOO_SMALL;
    }
    if (silent_buffers_overlap(sig, info.sig_len, pub, pub_len) ||
        silent_buffers_overlap(sig, info.sig_len, alias, alias_len) ||
        silent_buffers_overlap(sig, info.sig_len, nonce, nonce_len)) {
        return SILENT_ERR_OVERLAP;
    }

    suite = info.suite;
    write_be32(alias_len_be, (uint32_t)alias_len);
    write_be32(nonce_len_be, (uint32_t)nonce_len);

    chunks[0].data = (const uint8_t *)SILENT_DOMAIN_AUTH;
    chunks[0].len  = SILENT_DOMAIN_AUTH_ZLEN;
    chunks[1].data = &suite;
    chunks[1].len  = 1u;
    chunks[2].data = &purpose;
    chunks[2].len  = 1u;
    chunks[3].data = alias_len_be;
    chunks[3].len  = 4u;
    chunks[4].data = alias;
    chunks[4].len  = alias_len;
    chunks[5].data = pub;
    chunks[5].len  = pub_len;
    chunks[6].data = nonce_len_be;
    chunks[6].len  = 4u;
    chunks[7].data = nonce;
    chunks[7].len  = nonce_len;

    st = ops->sha512(ops->ctx, chunks, 8u, digest);
    if (st != SILENT_OK) {
        core_cleanse(ops, digest, sizeof(digest));
        core_cleanse(ops, sig, info.sig_len);
        return st;
    }

    st = ops->sig_sign(ops->ctx, suite,
                       SILENT_DOMAIN_AUTH, SILENT_DOMAIN_AUTH_CLEN,
                       digest, sig, info.sig_len);
    core_cleanse(ops, digest, sizeof(digest));
    if (st != SILENT_OK) {
        core_cleanse(ops, sig, info.sig_len);
        return st;
    }

    if (sig_len != NULL) {
        *sig_len = info.sig_len;
    }
    return SILENT_OK;
}

silent_status silent_core_auth_verify(
    const silent_ops *ops,
    const uint8_t *pub, size_t pub_len,
    uint8_t purpose,
    const uint8_t *alias, size_t alias_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *sig, size_t sig_len) {

    silent_suite_info info;
    silent_status st;
    uint8_t suite;
    uint8_t alias_len_be[4];
    uint8_t nonce_len_be[4];
    uint8_t digest[SILENT_DIGEST_LEN];
    silent_chunk chunks[8];

    if (ops == NULL || ops->validate_pub == NULL ||
        ops->sha512 == NULL || ops->sig_verify == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    if (!is_valid_auth_purpose(purpose)) {
        return SILENT_ERR_BAD_ARG;
    }
    if (alias == NULL || alias_len == 0u || alias_len > SILENT_MAX_ALIAS) {
        return SILENT_ERR_BAD_ARG;
    }
    if (nonce == NULL || nonce_len == 0u || nonce_len > SILENT_MAX_NONCE) {
        return SILENT_ERR_BAD_ARG;
    }
    if (sig == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    st = parse_pub_suite(pub, pub_len, &info);
    if (st != SILENT_OK) {
        return st;
    }

    /* Validate full public bundle BEFORE signature verification. */
    st = ops->validate_pub(ops->ctx, pub, pub_len);
    if (st != SILENT_OK) {
        return st;
    }

    if (sig_len != info.sig_len) {
        return SILENT_ERR_AUTH_FAILED;
    }

    suite = info.suite;
    write_be32(alias_len_be, (uint32_t)alias_len);
    write_be32(nonce_len_be, (uint32_t)nonce_len);

    chunks[0].data = (const uint8_t *)SILENT_DOMAIN_AUTH;
    chunks[0].len  = SILENT_DOMAIN_AUTH_ZLEN;
    chunks[1].data = &suite;
    chunks[1].len  = 1u;
    chunks[2].data = &purpose;
    chunks[2].len  = 1u;
    chunks[3].data = alias_len_be;
    chunks[3].len  = 4u;
    chunks[4].data = alias;
    chunks[4].len  = alias_len;
    chunks[5].data = pub;
    chunks[5].len  = pub_len;
    chunks[6].data = nonce_len_be;
    chunks[6].len  = 4u;
    chunks[7].data = nonce;
    chunks[7].len  = nonce_len;

    st = ops->sha512(ops->ctx, chunks, 8u, digest);
    if (st != SILENT_OK) {
        core_cleanse(ops, digest, sizeof(digest));
        return st;
    }

    st = ops->sig_verify(ops->ctx, pub, pub_len,
                         SILENT_DOMAIN_AUTH, SILENT_DOMAIN_AUTH_CLEN,
                         digest, sig, sig_len);
    core_cleanse(ops, digest, sizeof(digest));
    return st;
}

silent_status silent_core_seal(
    const silent_ops *ops,
    const uint8_t *sender_pub, size_t sender_pub_len,
    const uint8_t *recipient_pub, size_t recipient_pub_len,
    uint8_t context,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {

    silent_suite_info sender_info;
    silent_suite_info recipient_info;
    silent_status st;
    size_t out_needed = 0u;
    size_t body_len;
    uint8_t sender_suite;
    uint8_t *sig;
    uint8_t *body;
    uint8_t *magic;
    uint8_t *kem_ct;
    uint8_t *iv;
    uint8_t *ct;
    uint8_t *tag;
    uint8_t ss[SILENT_SS_LEN];
    uint8_t aead_key[SILENT_AEAD_KEY_LEN];
    uint8_t digest[SILENT_DIGEST_LEN];
    silent_chunk info_chunks[6];
    silent_chunk aad_chunks[6];
    silent_chunk sig_chunks[6];

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (ops == NULL || ops->validate_pub == NULL || ops->kem_encaps == NULL ||
        ops->random_bytes == NULL || ops->hkdf_sha512 == NULL ||
        ops->sha512 == NULL || ops->aead_seal == NULL ||
        ops->sig_sign == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    if (msg_len > SILENT_MAX_PLAINTEXT) {
        return SILENT_ERR_BAD_ARG;
    }
    if (msg_len > 0u && msg == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    if (out == NULL) {
        return SILENT_ERR_BAD_ARG;
    }

    st = parse_pub_suite(sender_pub, sender_pub_len, &sender_info);
    if (st != SILENT_OK) {
        return st;
    }
    st = parse_pub_suite(recipient_pub, recipient_pub_len, &recipient_info);
    if (st != SILENT_OK) {
        return st;
    }

    if (silent_core_add_overflow(sender_info.overhead, msg_len, &out_needed)) {
        return SILENT_ERR_BAD_ARG;
    }
    if (out_cap < out_needed) {
        return SILENT_ERR_BUFFER_TOO_SMALL;
    }
    if (silent_buffers_overlap(out, out_needed, sender_pub, sender_pub_len) ||
        silent_buffers_overlap(out, out_needed, recipient_pub, recipient_pub_len) ||
        silent_buffers_overlap(out, out_needed, msg, msg_len)) {
        return SILENT_ERR_OVERLAP;
    }

    memset(ss, 0, sizeof(ss));
    memset(aead_key, 0, sizeof(aead_key));
    memset(digest, 0, sizeof(digest));

    /* Validate full recipient public bundle before encapsulation. */
    st = ops->validate_pub(ops->ctx, recipient_pub, recipient_pub_len);
    if (st != SILENT_OK) {
        goto fail;
    }

    sender_suite = sender_info.suite;
    body_len = out_needed - sender_info.sig_len;

    sig    = out;
    body   = out + sender_info.sig_len;
    magic  = body;
    kem_ct = magic + SILENT_MAGIC_LEN;
    iv     = kem_ct + SILENT_KEM_CT_LEN;
    ct     = iv + SILENT_IV_LEN;
    tag    = ct + msg_len;

    magic[0] = (uint8_t)'S';
    magic[1] = (uint8_t)'C';
    magic[2] = 2u;
    magic[3] = sender_suite;

    st = ops->kem_encaps(ops->ctx, recipient_pub, recipient_pub_len, kem_ct, ss);
    if (st != SILENT_OK) {
        goto fail;
    }

    st = ops->random_bytes(ops->ctx, iv, SILENT_IV_LEN);
    if (st != SILENT_OK) {
        goto fail;
    }

    /* HKDF-SHA-512 combiner:
     * info = "SilentChat/v2/kdf\0"(18) || suite_id(1) || context(1)
     *        || kem_ct(1120) || recipient_pub || sender_pub */
    info_chunks[0].data = (const uint8_t *)SILENT_DOMAIN_KDF;
    info_chunks[0].len  = SILENT_DOMAIN_KDF_LEN;
    info_chunks[1].data = &sender_suite;
    info_chunks[1].len  = 1u;
    info_chunks[2].data = &context;
    info_chunks[2].len  = 1u;
    info_chunks[3].data = kem_ct;
    info_chunks[3].len  = SILENT_KEM_CT_LEN;
    info_chunks[4].data = recipient_pub;
    info_chunks[4].len  = recipient_pub_len;
    info_chunks[5].data = sender_pub;
    info_chunks[5].len  = sender_pub_len;

    st = ops->hkdf_sha512(ops->ctx,
                          (const uint8_t *)SILENT_DOMAIN_SALT,
                          SILENT_DOMAIN_SALT_LEN,
                          ss, SILENT_SS_LEN,
                          info_chunks, 6u,
                          aead_key, SILENT_AEAD_KEY_LEN);
    core_cleanse(ops, ss, sizeof(ss));
    if (st != SILENT_OK) {
        goto fail;
    }

    /* AES-256-GCM AAD:
     * aad = "SilentChat/v2/aad\0"(18) || magic(4) || context(1)
     *       || kem_ct(1120) || sender_pub || recipient_pub */
    aad_chunks[0].data = (const uint8_t *)SILENT_DOMAIN_AAD;
    aad_chunks[0].len  = SILENT_DOMAIN_AAD_LEN;
    aad_chunks[1].data = magic;
    aad_chunks[1].len  = SILENT_MAGIC_LEN;
    aad_chunks[2].data = &context;
    aad_chunks[2].len  = 1u;
    aad_chunks[3].data = kem_ct;
    aad_chunks[3].len  = SILENT_KEM_CT_LEN;
    aad_chunks[4].data = sender_pub;
    aad_chunks[4].len  = sender_pub_len;
    aad_chunks[5].data = recipient_pub;
    aad_chunks[5].len  = recipient_pub_len;

    st = ops->aead_seal(ops->ctx, aead_key, iv, aad_chunks, 6u,
                        msg, msg_len, (msg_len > 0u) ? ct : NULL, tag);
    core_cleanse(ops, aead_key, sizeof(aead_key));
    if (st != SILENT_OK) {
        goto fail;
    }

    /* Envelope signature transcript:
     * digest = SHA-512("SilentChat/v2/envelope\0"(23) || suite_id(1)
     *                  || context(1) || sender_pub || recipient_pub || body) */
    sig_chunks[0].data = (const uint8_t *)SILENT_DOMAIN_ENVELOPE;
    sig_chunks[0].len  = SILENT_DOMAIN_ENVELOPE_ZLEN;
    sig_chunks[1].data = &sender_suite;
    sig_chunks[1].len  = 1u;
    sig_chunks[2].data = &context;
    sig_chunks[2].len  = 1u;
    sig_chunks[3].data = sender_pub;
    sig_chunks[3].len  = sender_pub_len;
    sig_chunks[4].data = recipient_pub;
    sig_chunks[4].len  = recipient_pub_len;
    sig_chunks[5].data = body;
    sig_chunks[5].len  = body_len;

    st = ops->sha512(ops->ctx, sig_chunks, 6u, digest);
    if (st != SILENT_OK) {
        goto fail;
    }

    st = ops->sig_sign(ops->ctx, sender_suite,
                       SILENT_DOMAIN_ENVELOPE, SILENT_DOMAIN_ENVELOPE_CLEN,
                       digest, sig, sender_info.sig_len);
    core_cleanse(ops, digest, sizeof(digest));
    if (st != SILENT_OK) {
        goto fail;
    }

    if (out_len != NULL) {
        *out_len = out_needed;
    }
    return SILENT_OK;

fail:
    core_cleanse(ops, ss, sizeof(ss));
    core_cleanse(ops, aead_key, sizeof(aead_key));
    core_cleanse(ops, digest, sizeof(digest));
    core_cleanse(ops, out, out_needed);
    return st;
}

silent_status silent_core_open(
    const silent_ops *ops,
    const uint8_t *recipient_pub, size_t recipient_pub_len,
    const uint8_t *sender_pub, size_t sender_pub_len,
    uint8_t context,
    const uint8_t *env, size_t env_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {

    silent_suite_info recipient_info;
    silent_suite_info sender_info;
    silent_status st;
    size_t pt_len;
    size_t body_len;
    uint8_t sender_suite;
    const uint8_t *sig;
    const uint8_t *body;
    const uint8_t *magic;
    const uint8_t *kem_ct;
    const uint8_t *iv;
    const uint8_t *ct;
    const uint8_t *tag;
    uint8_t ss[SILENT_SS_LEN];
    uint8_t aead_key[SILENT_AEAD_KEY_LEN];
    uint8_t digest[SILENT_DIGEST_LEN];
    silent_chunk sig_chunks[6];
    silent_chunk info_chunks[6];
    silent_chunk aad_chunks[6];

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (ops == NULL || ops->validate_pub == NULL || ops->kem_decaps == NULL ||
        ops->hkdf_sha512 == NULL || ops->sha512 == NULL ||
        ops->aead_open == NULL || ops->sig_verify == NULL) {
        return SILENT_ERR_BAD_ARG;
    }
    if (env == NULL) {
        return SILENT_ERR_BAD_ARG;
    }

    st = parse_pub_suite(recipient_pub, recipient_pub_len, &recipient_info);
    if (st != SILENT_OK) {
        return st;
    }
    st = parse_pub_suite(sender_pub, sender_pub_len, &sender_info);
    if (st != SILENT_OK) {
        return st;
    }

    if (env_len < sender_info.overhead) {
        return SILENT_ERR_AUTH_FAILED;
    }
    pt_len = env_len - sender_info.overhead;
    if (pt_len > SILENT_MAX_PLAINTEXT) {
        return SILENT_ERR_BAD_ARG;
    }
    if (pt_len > 0u) {
        if (out == NULL) {
            return SILENT_ERR_BAD_ARG;
        }
        if (out_cap < pt_len) {
            return SILENT_ERR_BUFFER_TOO_SMALL;
        }
        if (silent_buffers_overlap(out, pt_len, recipient_pub, recipient_pub_len) ||
            silent_buffers_overlap(out, pt_len, sender_pub, sender_pub_len) ||
            silent_buffers_overlap(out, pt_len, env, env_len)) {
            return SILENT_ERR_OVERLAP;
        }
    }

    memset(ss, 0, sizeof(ss));
    memset(aead_key, 0, sizeof(aead_key));
    memset(digest, 0, sizeof(digest));

    sender_suite = sender_info.suite;
    body_len = env_len - sender_info.sig_len;

    sig    = env;
    body   = env + sender_info.sig_len;
    magic  = body;
    kem_ct = magic + SILENT_MAGIC_LEN;
    iv     = kem_ct + SILENT_KEM_CT_LEN;
    ct     = iv + SILENT_IV_LEN;
    tag    = ct + pt_len;

    /* Validate sender public bundle before verification. */
    st = ops->validate_pub(ops->ctx, sender_pub, sender_pub_len);
    if (st != SILENT_OK) {
        goto fail;
    }

    if (!silent_core_check_magic(magic, sender_suite)) {
        st = SILENT_ERR_AUTH_FAILED;
        goto fail;
    }

    /* Verify-then-decrypt: authenticate signature before decapsulating. */
    sig_chunks[0].data = (const uint8_t *)SILENT_DOMAIN_ENVELOPE;
    sig_chunks[0].len  = SILENT_DOMAIN_ENVELOPE_ZLEN;
    sig_chunks[1].data = &sender_suite;
    sig_chunks[1].len  = 1u;
    sig_chunks[2].data = &context;
    sig_chunks[2].len  = 1u;
    sig_chunks[3].data = sender_pub;
    sig_chunks[3].len  = sender_pub_len;
    sig_chunks[4].data = recipient_pub;
    sig_chunks[4].len  = recipient_pub_len;
    sig_chunks[5].data = body;
    sig_chunks[5].len  = body_len;

    st = ops->sha512(ops->ctx, sig_chunks, 6u, digest);
    if (st != SILENT_OK) {
        goto fail;
    }

    st = ops->sig_verify(ops->ctx, sender_pub, sender_pub_len,
                         SILENT_DOMAIN_ENVELOPE, SILENT_DOMAIN_ENVELOPE_CLEN,
                         digest, sig, sender_info.sig_len);
    core_cleanse(ops, digest, sizeof(digest));
    if (st != SILENT_OK) {
        goto fail;
    }

    st = ops->kem_decaps(ops->ctx, kem_ct, ss);
    if (st != SILENT_OK) {
        goto fail;
    }

    info_chunks[0].data = (const uint8_t *)SILENT_DOMAIN_KDF;
    info_chunks[0].len  = SILENT_DOMAIN_KDF_LEN;
    info_chunks[1].data = &sender_suite;
    info_chunks[1].len  = 1u;
    info_chunks[2].data = &context;
    info_chunks[2].len  = 1u;
    info_chunks[3].data = kem_ct;
    info_chunks[3].len  = SILENT_KEM_CT_LEN;
    info_chunks[4].data = recipient_pub;
    info_chunks[4].len  = recipient_pub_len;
    info_chunks[5].data = sender_pub;
    info_chunks[5].len  = sender_pub_len;

    st = ops->hkdf_sha512(ops->ctx,
                          (const uint8_t *)SILENT_DOMAIN_SALT,
                          SILENT_DOMAIN_SALT_LEN,
                          ss, SILENT_SS_LEN,
                          info_chunks, 6u,
                          aead_key, SILENT_AEAD_KEY_LEN);
    core_cleanse(ops, ss, sizeof(ss));
    if (st != SILENT_OK) {
        goto fail;
    }

    aad_chunks[0].data = (const uint8_t *)SILENT_DOMAIN_AAD;
    aad_chunks[0].len  = SILENT_DOMAIN_AAD_LEN;
    aad_chunks[1].data = magic;
    aad_chunks[1].len  = SILENT_MAGIC_LEN;
    aad_chunks[2].data = &context;
    aad_chunks[2].len  = 1u;
    aad_chunks[3].data = kem_ct;
    aad_chunks[3].len  = SILENT_KEM_CT_LEN;
    aad_chunks[4].data = sender_pub;
    aad_chunks[4].len  = sender_pub_len;
    aad_chunks[5].data = recipient_pub;
    aad_chunks[5].len  = recipient_pub_len;

    st = ops->aead_open(ops->ctx, aead_key, iv, aad_chunks, 6u,
                        (pt_len > 0u) ? ct : NULL, pt_len,
                        tag, (pt_len > 0u) ? out : NULL);
    core_cleanse(ops, aead_key, sizeof(aead_key));
    if (st != SILENT_OK) {
        goto fail;
    }

    if (out_len != NULL) {
        *out_len = pt_len;
    }
    return SILENT_OK;

fail:
    core_cleanse(ops, ss, sizeof(ss));
    core_cleanse(ops, aead_key, sizeof(aead_key));
    core_cleanse(ops, digest, sizeof(digest));
    if (out != NULL && pt_len > 0u) {
        core_cleanse(ops, out, pt_len);
    }
    return st;
}
