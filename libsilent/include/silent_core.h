#ifndef LIBSILENT_CORE_H
#define LIBSILENT_CORE_H

#include "silent.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Domain separation constants */
#define SILENT_DOMAIN_SALT          "SilentChat/v2/salt"
#define SILENT_DOMAIN_SALT_LEN      18u
#define SILENT_DOMAIN_KDF           "SilentChat/v2/kdf"
#define SILENT_DOMAIN_KDF_LEN       18u  /* includes trailing NUL */
#define SILENT_DOMAIN_AAD           "SilentChat/v2/aad"
#define SILENT_DOMAIN_AAD_LEN       18u  /* includes trailing NUL */
#define SILENT_DOMAIN_ENVELOPE      "SilentChat/v2/envelope"
#define SILENT_DOMAIN_ENVELOPE_ZLEN 23u  /* includes trailing NUL */
#define SILENT_DOMAIN_ENVELOPE_CLEN 22u  /* FIPS 204/205 context-string (no NUL) */
#define SILENT_DOMAIN_AUTH          "SilentChat/v2/auth"
#define SILENT_DOMAIN_AUTH_ZLEN     19u  /* includes trailing NUL */
#define SILENT_DOMAIN_AUTH_CLEN     18u  /* FIPS 204/205 context-string (no NUL) */

#define SILENT_DIGEST_LEN           64u  /* SHA-512 output length */

/* Read-only byte slice used for zero-allocation scatter-gather transcripts. */
typedef struct silent_chunk {
    const uint8_t *data;
    size_t         len;
} silent_chunk;

/* Abstract cryptographic backend operations invoked by the verified C99 core. */
typedef struct silent_ops {
    void *ctx;

    /* Validate full public bundle (suite, length, ML-KEM-768, X25519, sig pk). */
    silent_status (*validate_pub)(void *ctx,
                                  const uint8_t *pub, size_t pub_len);

    /* Hybrid KEM encapsulate to recipient_pub -> kem_ct[1120], ss[64]. */
    silent_status (*kem_encaps)(void *ctx,
                                const uint8_t *recipient_pub,
                                size_t recipient_pub_len,
                                uint8_t kem_ct[SILENT_KEM_CT_LEN],
                                uint8_t ss[SILENT_SS_LEN]);

    /* Hybrid KEM decapsulate kem_ct[1120] using ctx's identity -> ss[64]. */
    silent_status (*kem_decaps)(void *ctx,
                                const uint8_t kem_ct[SILENT_KEM_CT_LEN],
                                uint8_t ss[SILENT_SS_LEN]);

    /* Cryptographically secure random bytes. */
    silent_status (*random_bytes)(void *ctx, uint8_t *buf, size_t len);

    /* HKDF-SHA-512 over salt, ikm, and chunked info -> out[out_len]. */
    silent_status (*hkdf_sha512)(void *ctx,
                                 const uint8_t *salt, size_t salt_len,
                                 const uint8_t *ikm, size_t ikm_len,
                                 const silent_chunk *info_chunks,
                                 size_t n_info_chunks,
                                 uint8_t *out, size_t out_len);

    /* SHA-512 over chunked input -> out[64]. */
    silent_status (*sha512)(void *ctx,
                            const silent_chunk *chunks, size_t n_chunks,
                            uint8_t out[SILENT_DIGEST_LEN]);

    /* AES-256-GCM seal with chunked AAD. pt/ct may be NULL when pt_len == 0. */
    silent_status (*aead_seal)(void *ctx,
                               const uint8_t key[SILENT_AEAD_KEY_LEN],
                               const uint8_t iv[SILENT_IV_LEN],
                               const silent_chunk *aad_chunks,
                               size_t n_aad_chunks,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[SILENT_TAG_LEN]);

    /* AES-256-GCM open with chunked AAD. ct/pt may be NULL when ct_len == 0. */
    silent_status (*aead_open)(void *ctx,
                               const uint8_t key[SILENT_AEAD_KEY_LEN],
                               const uint8_t iv[SILENT_IV_LEN],
                               const silent_chunk *aad_chunks,
                               size_t n_aad_chunks,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[SILENT_TAG_LEN],
                               uint8_t *pt);

    /* Sign digest[64] with FIPS 204/205 context-string using ctx's identity. */
    silent_status (*sig_sign)(void *ctx,
                              uint8_t suite,
                              const char *context_str, size_t context_str_len,
                              const uint8_t digest[SILENT_DIGEST_LEN],
                              uint8_t *sig, size_t sig_len);

    /* Verify sig over digest[64] with FIPS 204/205 context-string using pub. */
    silent_status (*sig_verify)(void *ctx,
                                const uint8_t *pub, size_t pub_len,
                                const char *context_str, size_t context_str_len,
                                const uint8_t digest[SILENT_DIGEST_LEN],
                                const uint8_t *sig, size_t sig_len);

    /* Secure memory wipe (must not be optimized away). May be NULL for fallback. */
    void (*cleanse)(void *buf, size_t len);
} silent_ops;

/* Overflow-safe unsigned addition: returns 1 on overflow, 0 on success. */
int silent_core_add_overflow(size_t a, size_t b, size_t *sum);

/* Returns 1 if [a, a + a_len) and [b, b + b_len) overlap, 0 otherwise. */
int silent_buffers_overlap(const void *a, size_t a_len,
                           const void *b, size_t b_len);

/* Returns 1 if magic equals {'S', 'C', 2, expected_suite}, 0 otherwise. */
int silent_core_check_magic(const uint8_t magic[SILENT_MAGIC_LEN],
                            uint8_t expected_suite);

/* Core implementation of authentication signing (zero heap allocation). */
silent_status silent_core_auth_sign(
    const silent_ops *ops,
    const uint8_t *pub, size_t pub_len,
    uint8_t purpose,
    const uint8_t *alias, size_t alias_len,
    const uint8_t *nonce, size_t nonce_len,
    uint8_t *sig, size_t sig_cap, size_t *sig_len);

/* Core implementation of authentication verification (zero heap allocation). */
silent_status silent_core_auth_verify(
    const silent_ops *ops,
    const uint8_t *pub, size_t pub_len,
    uint8_t purpose,
    const uint8_t *alias, size_t alias_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *sig, size_t sig_len);

/* Core implementation of envelope sealing (zero heap allocation). */
silent_status silent_core_seal(
    const silent_ops *ops,
    const uint8_t *sender_pub, size_t sender_pub_len,
    const uint8_t *recipient_pub, size_t recipient_pub_len,
    uint8_t context,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Core implementation of envelope opening (zero heap allocation). */
silent_status silent_core_open(
    const silent_ops *ops,
    const uint8_t *recipient_pub, size_t recipient_pub_len,
    const uint8_t *sender_pub, size_t sender_pub_len,
    uint8_t context,
    const uint8_t *env, size_t env_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* LIBSILENT_CORE_H */
