#ifndef LIBSILENT_H
#define LIBSILENT_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#  ifdef SILENT_BUILDING
#    define SILENT_API __declspec(dllexport)
#  else
#    define SILENT_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define SILENT_API __attribute__((visibility("default")))
#else
#  define SILENT_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Library version (major << 16 | minor << 8 | patch) */
#define SILENT_VERSION          0x00020000u

/* Fixed component sizes shared across suites */
#define SILENT_MAGIC_LEN        4u
#define SILENT_KEM_PQ_SEED_LEN  64u
#define SILENT_KEM_PQ_PUB_LEN   1184u
#define SILENT_KEM_PQ_CT_LEN    1088u
#define SILENT_KEM_EC_PRIV_LEN  32u
#define SILENT_KEM_EC_PUB_LEN   32u
#define SILENT_KEM_EC_CT_LEN    32u
#define SILENT_KEM_CT_LEN       1120u  /* ML-KEM-768 (1088) + X25519 (32) */
#define SILENT_IV_LEN           12u
#define SILENT_TAG_LEN          16u
#define SILENT_SS_LEN           64u    /* ML-KEM-768 (32) + X25519 (32) */
#define SILENT_AEAD_KEY_LEN     32u

/* Suite 1 (SILENT_SUITE_HYBRID_MLDSA):
 *   KEM: ML-KEM-768 + X25519
 *   Sig: ML-DSA-65 (32B seed, 1952B pub, 3309B sig)
 *   secret = [suite(1) | mlkem_seed(64) | x25519_priv(32) | mldsa_seed(32)]
 *   public = [suite(1) | mlkem_pk(1184) | x25519_pk(32)   | mldsa_pk(1952)]
 */
#define SILENT_SUITE1_SECRET    129u
#define SILENT_SUITE1_PUBLIC    3169u
#define SILENT_SUITE1_SIGNATURE 3309u
#define SILENT_SUITE1_OVERHEAD  4461u  /* 3309 + 4 + 1120 + 12 + 16 */

/* Suite 2 (SILENT_SUITE_HYBRID_SLHDSA, default):
 *   KEM: ML-KEM-768 + X25519
 *   Sig: SLH-DSA-SHA2-128f (48B seed, 32B pub, 17088B sig)
 *   secret = [suite(1) | mlkem_seed(64) | x25519_priv(32) | slhdsa_seed(48)]
 *   public = [suite(1) | mlkem_pk(1184) | x25519_pk(32)   | slhdsa_pk(32)]
 */
#define SILENT_SUITE2_SECRET    145u
#define SILENT_SUITE2_PUBLIC    1249u
#define SILENT_SUITE2_SIGNATURE 17088u
#define SILENT_SUITE2_OVERHEAD  18240u /* 17088 + 4 + 1120 + 12 + 16 */

/* Upper bounds across all supported suites */
#define SILENT_MAX_SECRET       145u
#define SILENT_MAX_PUBLIC       3169u
#define SILENT_MAX_SIGNATURE    17088u
#define SILENT_MAX_OVERHEAD     18240u

/* Protocol input bounds (overflow-safe on both 32-bit WASM and 64-bit) */
#define SILENT_MAX_ALIAS        64u
#define SILENT_MAX_NONCE        1024u
#define SILENT_MAX_PLAINTEXT    (64u * 1024u * 1024u)

typedef enum silent_status {
    SILENT_OK                   =  0,
    SILENT_ERR_BAD_ARG          = -1,
    SILENT_ERR_OVERLAP          = -2,
    SILENT_ERR_BUFFER_TOO_SMALL = -3,
    SILENT_ERR_BAD_SUITE        = -4,
    SILENT_ERR_BAD_KEY          = -5,
    SILENT_ERR_AUTH_FAILED      = -6,
    SILENT_ERR_DECRYPT_FAILED   = -7,
    SILENT_ERR_CRYPTO           = -8,
    SILENT_ERR_OOM              = -9
} silent_status;

typedef enum silent_suite {
    SILENT_SUITE_HYBRID_MLDSA  = 1,
    SILENT_SUITE_HYBRID_SLHDSA = 2,
    SILENT_SUITE_DEFAULT       = 2
} silent_suite;

typedef enum silent_auth_purpose {
    SILENT_AUTH_REGISTER = 1,
    SILENT_AUTH_LOGIN    = 2
} silent_auth_purpose;

typedef struct silent_suite_info {
    uint8_t suite;
    size_t  secret_len;
    size_t  public_len;
    size_t  kem_ct_len;
    size_t  sig_len;
    size_t  overhead;
} silent_suite_info;

/* Opaque identity handle caching expanded keys and derived public bundle. */
typedef struct silent_identity silent_identity;

/* Return SILENT_VERSION. */
SILENT_API uint32_t silent_version(void);

/* Query exact wire and key lengths for a cryptographic suite. */
SILENT_API silent_status silent_get_suite_info(
    uint8_t suite, silent_suite_info *out);

/* Generate a new self-describing secret key bundle for the requested suite. */
SILENT_API silent_status silent_generate(
    uint8_t suite, uint8_t *secret, size_t secret_cap, size_t *secret_len);

/* Expand and cache a secret key bundle into an opaque identity handle. */
SILENT_API silent_status silent_identity_create(
    const uint8_t *secret, size_t secret_len, silent_identity **out);

/* Cleanse and release an identity handle (NULL-safe). */
SILENT_API void silent_identity_free(silent_identity *id);

/* Return the suite ID of an identity handle, or 0 if id is NULL. */
SILENT_API uint8_t silent_identity_suite(const silent_identity *id);

/* Copy the cached self-describing public key bundle of an identity. */
SILENT_API silent_status silent_identity_public(
    const silent_identity *id, uint8_t *pub, size_t pub_cap, size_t *pub_len);

/* Validate a public key bundle (suite, length, ML-KEM-768, X25519, sig key). */
SILENT_API silent_status silent_public_validate(
    const uint8_t *pub, size_t pub_len);

/* Sign an authentication challenge bound to purpose, alias, public bundle, and nonce. */
SILENT_API silent_status silent_auth_sign(
    const silent_identity *id, uint8_t purpose,
    const uint8_t *alias, size_t alias_len,
    const uint8_t *nonce, size_t nonce_len,
    uint8_t *sig, size_t sig_cap, size_t *sig_len);

/* Validate public bundle and verify an authentication signature. */
SILENT_API silent_status silent_auth_verify(
    const uint8_t *pub, size_t pub_len, uint8_t purpose,
    const uint8_t *alias, size_t alias_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *sig, size_t sig_len);

/* Encrypt and sign a message for recipient_pub under application context.
 * Inputs and outputs must not overlap. msg may be NULL when msg_len == 0.
 * On any failure after validation, out is cleansed. */
SILENT_API silent_status silent_seal(
    const silent_identity *id,
    const uint8_t *recipient_pub, size_t recipient_pub_len,
    uint8_t context,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Verify and decrypt an envelope from sender_pub under application context.
 * Inputs and outputs must not overlap. out may be NULL when plaintext is 0 bytes.
 * On any failure after validation, out is cleansed. */
SILENT_API silent_status silent_open(
    const silent_identity *id,
    const uint8_t *sender_pub, size_t sender_pub_len,
    uint8_t context,
    const uint8_t *env, size_t env_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* LIBSILENT_H */
