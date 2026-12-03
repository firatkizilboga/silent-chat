#include "silent.h"
#include "silent_core.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <array>
#include <cstring>
#include <memory>
#include <new>

namespace {

template <class T, void (*Fn)(T *)>
using Handle = std::unique_ptr<T, decltype(Fn)>;

using Key      = Handle<EVP_PKEY, EVP_PKEY_free>;
using KeyCtx   = Handle<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
using MdCtx    = Handle<EVP_MD_CTX, EVP_MD_CTX_free>;
using CipherCtx = Handle<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;
using Kdf      = Handle<EVP_KDF, EVP_KDF_free>;
using KdfCtx   = Handle<EVP_KDF_CTX, EVP_KDF_CTX_free>;

constexpr size_t kMlDsaSeedLen   = 32u;
constexpr size_t kMlDsaPubLen    = 1952u;
constexpr size_t kSlhDsaSeedLen  = 48u;
constexpr size_t kSlhDsaPubLen   = 32u;
constexpr size_t kKemPubOffset   = 1u;
constexpr size_t kX25519PubOffset = kKemPubOffset + SILENT_KEM_PQ_PUB_LEN;
constexpr size_t kSigPubOffset   = kX25519PubOffset + SILENT_KEM_EC_PUB_LEN;
constexpr size_t kKemSeedOffset  = 1u;
constexpr size_t kX25519PrivOffset = kKemSeedOffset + SILENT_KEM_PQ_SEED_LEN;
constexpr size_t kSigSeedOffset  = kX25519PrivOffset + SILENT_KEM_EC_PRIV_LEN;
constexpr size_t kMaxHkdfInfoLen = 8192u;

void clearOsslErrors() noexcept {
    ERR_clear_error();
}

bool isAllZero(const uint8_t *buf, size_t len) noexcept {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < len; ++i) {
        acc |= buf[i];
    }
    return acc == 0u;
}

bool publicCheck(EVP_PKEY *pkey) noexcept {
    if (!pkey) {
        return false;
    }
    KeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_public_check(ctx.get()) != 1) {
        clearOsslErrors();
        return false;
    }
    return true;
}

Key importFromData(const char *alg, int selection,
                   const char *param_name, const uint8_t *data, size_t len) noexcept {
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(param_name,
            const_cast<uint8_t *>(data), len),
        OSSL_PARAM_construct_end()
    };
    KeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *raw = nullptr;
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, selection, params) != 1 || !raw) {
        clearOsslErrors();
        return Key(nullptr, EVP_PKEY_free);
    }
    return Key(raw, EVP_PKEY_free);
}

Key importMlKemPrivate(const uint8_t *seed) noexcept {
    return importFromData("ML-KEM-768", EVP_PKEY_KEYPAIR,
                          OSSL_PKEY_PARAM_ML_KEM_SEED, seed, SILENT_KEM_PQ_SEED_LEN);
}

Key importMlKemPublic(const uint8_t *pub) noexcept {
    Key key = importFromData("ML-KEM-768", EVP_PKEY_PUBLIC_KEY,
                             OSSL_PKEY_PARAM_PUB_KEY, pub, SILENT_KEM_PQ_PUB_LEN);
    if (!publicCheck(key.get())) {
        return Key(nullptr, EVP_PKEY_free);
    }
    return key;
}

Key importX25519Private(const uint8_t *priv) noexcept {
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                         priv, SILENT_KEM_EC_PRIV_LEN),
            EVP_PKEY_free);
    if (!key) {
        clearOsslErrors();
    }
    return key;
}

Key importX25519Public(const uint8_t *pub) noexcept {
    Key peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                         pub, SILENT_KEM_EC_PUB_LEN),
             EVP_PKEY_free);
    if (!peer || !publicCheck(peer.get())) {
        clearOsslErrors();
        return Key(nullptr, EVP_PKEY_free);
    }

    /* Reject all small-order Curve25519 points by testing scalar multiplication
     * with a fixed valid RFC 7748 clamped scalar (multiple of 8). */
    static constexpr uint8_t kProbeScalar[SILENT_KEM_EC_PRIV_LEN] = {
        0x48u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u
    };
    Key probe = importX25519Private(kProbeScalar);
    if (!probe) {
        return Key(nullptr, EVP_PKEY_free);
    }
    KeyCtx dctx(EVP_PKEY_CTX_new(probe.get(), nullptr), EVP_PKEY_CTX_free);
    uint8_t shared[32] = {};
    size_t shared_len = sizeof(shared);
    bool ok = dctx &&
              EVP_PKEY_derive_init(dctx.get()) == 1 &&
              EVP_PKEY_derive_set_peer(dctx.get(), peer.get()) == 1 &&
              EVP_PKEY_derive(dctx.get(), shared, &shared_len) == 1 &&
              shared_len == sizeof(shared) &&
              !isAllZero(shared, sizeof(shared));
    OPENSSL_cleanse(shared, sizeof(shared));
    if (!ok) {
        clearOsslErrors();
        return Key(nullptr, EVP_PKEY_free);
    }
    return peer;
}

Key importMlDsaPrivate(const uint8_t *seed) noexcept {
    return importFromData("ML-DSA-65", EVP_PKEY_KEYPAIR,
                          OSSL_PKEY_PARAM_ML_DSA_SEED, seed, kMlDsaSeedLen);
}

Key importSlhDsaPrivate(const uint8_t *seed) noexcept {
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED,
            const_cast<uint8_t *>(seed), kSlhDsaSeedLen),
        OSSL_PARAM_construct_end()
    };
    KeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHA2-128f", nullptr),
               EVP_PKEY_CTX_free);
    EVP_PKEY *raw = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_params(ctx.get(), params) != 1 ||
        EVP_PKEY_keygen(ctx.get(), &raw) != 1 || !raw) {
        clearOsslErrors();
        return Key(nullptr, EVP_PKEY_free);
    }
    return Key(raw, EVP_PKEY_free);
}

Key importSigPublic(uint8_t suite, const uint8_t *pub, size_t pub_len) noexcept {
    const char *alg = nullptr;
    size_t expected_len = 0u;
    if (suite == static_cast<uint8_t>(SILENT_SUITE_HYBRID_MLDSA)) {
        alg = "ML-DSA-65";
        expected_len = kMlDsaPubLen;
    } else if (suite == static_cast<uint8_t>(SILENT_SUITE_HYBRID_SLHDSA)) {
        alg = "SLH-DSA-SHA2-128f";
        expected_len = kSlhDsaPubLen;
    } else {
        return Key(nullptr, EVP_PKEY_free);
    }
    if (pub_len != expected_len) {
        return Key(nullptr, EVP_PKEY_free);
    }
    Key key = importFromData(alg, EVP_PKEY_PUBLIC_KEY,
                             OSSL_PKEY_PARAM_PUB_KEY, pub, expected_len);
    if (!publicCheck(key.get())) {
        return Key(nullptr, EVP_PKEY_free);
    }
    return key;
}

bool exportOctetPub(EVP_PKEY *pkey, uint8_t *out, size_t expected_len) noexcept {
    size_t written = 0u;
    if (!pkey ||
        EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                        out, expected_len, &written) != 1 ||
        written != expected_len) {
        clearOsslErrors();
        return false;
    }
    return true;
}

} // namespace

struct silent_identity {
    uint8_t suite = 0u;
    size_t pub_len = 0u;
    std::array<uint8_t, SILENT_MAX_PUBLIC> pub_bundle{};
    Key mlkem_key{nullptr, EVP_PKEY_free};
    Key x25519_key{nullptr, EVP_PKEY_free};
    Key sig_key{nullptr, EVP_PKEY_free};

    ~silent_identity() {
        mlkem_key.reset();
        x25519_key.reset();
        sig_key.reset();
        OPENSSL_cleanse(pub_bundle.data(), pub_bundle.size());
        suite = 0u;
        pub_len = 0u;
    }
};

namespace {

silent_status ops_validate_pub(void *ctx, const uint8_t *pub, size_t pub_len) noexcept {
    (void)ctx;
    if (!pub || pub_len == 0u) {
        return SILENT_ERR_BAD_ARG;
    }
    silent_suite_info info;
    silent_status st = silent_get_suite_info(pub[0], &info);
    if (st != SILENT_OK) {
        return st;
    }
    if (pub_len != info.public_len) {
        return SILENT_ERR_BAD_KEY;
    }

    Key mlkem_pub = importMlKemPublic(pub + kKemPubOffset);
    if (!mlkem_pub) {
        return SILENT_ERR_BAD_KEY;
    }
    Key x25519_pub = importX25519Public(pub + kX25519PubOffset);
    if (!x25519_pub) {
        return SILENT_ERR_BAD_KEY;
    }
    size_t sig_pub_len = pub_len - kSigPubOffset;
    Key sig_pub = importSigPublic(info.suite, pub + kSigPubOffset, sig_pub_len);
    if (!sig_pub) {
        return SILENT_ERR_BAD_KEY;
    }
    return SILENT_OK;
}

silent_status ops_kem_encaps(void *ctx,
                             const uint8_t *recipient_pub, size_t recipient_pub_len,
                             uint8_t kem_ct[SILENT_KEM_CT_LEN],
                             uint8_t ss[SILENT_SS_LEN]) noexcept {
    (void)ctx;
    if (!recipient_pub || recipient_pub_len < kSigPubOffset) {
        return SILENT_ERR_BAD_KEY;
    }

    /* 1. ML-KEM-768 encapsulation */
    Key mlkem_pub = importMlKemPublic(recipient_pub + kKemPubOffset);
    if (!mlkem_pub) {
        return SILENT_ERR_BAD_KEY;
    }
    KeyCtx kctx(EVP_PKEY_CTX_new(mlkem_pub.get(), nullptr), EVP_PKEY_CTX_free);
    size_t ct_pq_len = SILENT_KEM_PQ_CT_LEN;
    size_t ss_pq_len = 32u;
    if (!kctx ||
        EVP_PKEY_encapsulate_init(kctx.get(), nullptr) != 1 ||
        EVP_PKEY_encapsulate(kctx.get(), kem_ct, &ct_pq_len, ss, &ss_pq_len) != 1 ||
        ct_pq_len != SILENT_KEM_PQ_CT_LEN || ss_pq_len != 32u) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        OPENSSL_cleanse(kem_ct, SILENT_KEM_CT_LEN);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }

    /* 2. Ephemeral X25519 keygen + ECDH */
    KeyCtx gctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *eph_raw = nullptr;
    if (!gctx || EVP_PKEY_keygen_init(gctx.get()) != 1 ||
        EVP_PKEY_keygen(gctx.get(), &eph_raw) != 1 || !eph_raw) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        OPENSSL_cleanse(kem_ct, SILENT_KEM_CT_LEN);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    Key eph(eph_raw, EVP_PKEY_free);

    size_t eph_pub_len = SILENT_KEM_EC_CT_LEN;
    if (EVP_PKEY_get_raw_public_key(eph.get(),
                                    kem_ct + SILENT_KEM_PQ_CT_LEN,
                                    &eph_pub_len) != 1 ||
        eph_pub_len != SILENT_KEM_EC_CT_LEN) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        OPENSSL_cleanse(kem_ct, SILENT_KEM_CT_LEN);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }

    Key peer_ec = importX25519Public(recipient_pub + kX25519PubOffset);
    if (!peer_ec) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        OPENSSL_cleanse(kem_ct, SILENT_KEM_CT_LEN);
        return SILENT_ERR_BAD_KEY;
    }

    KeyCtx dctx(EVP_PKEY_CTX_new(eph.get(), nullptr), EVP_PKEY_CTX_free);
    size_t ss_ec_len = 32u;
    if (!dctx ||
        EVP_PKEY_derive_init(dctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(dctx.get(), peer_ec.get()) != 1 ||
        EVP_PKEY_derive(dctx.get(), ss + 32u, &ss_ec_len) != 1 ||
        ss_ec_len != 32u ||
        isAllZero(ss + 32u, 32u)) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        OPENSSL_cleanse(kem_ct, SILENT_KEM_CT_LEN);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }

    return SILENT_OK;
}

silent_status ops_kem_decaps(void *ctx,
                             const uint8_t kem_ct[SILENT_KEM_CT_LEN],
                             uint8_t ss[SILENT_SS_LEN]) noexcept {
    const auto *id = static_cast<const silent_identity *>(ctx);
    if (!id || !id->mlkem_key || !id->x25519_key) {
        return SILENT_ERR_BAD_ARG;
    }

    /* 1. ML-KEM-768 decapsulation */
    KeyCtx kctx(EVP_PKEY_CTX_new(id->mlkem_key.get(), nullptr), EVP_PKEY_CTX_free);
    size_t ss_pq_len = 32u;
    if (!kctx ||
        EVP_PKEY_decapsulate_init(kctx.get(), nullptr) != 1 ||
        EVP_PKEY_decapsulate(kctx.get(), ss, &ss_pq_len,
                             kem_ct, SILENT_KEM_PQ_CT_LEN) != 1 ||
        ss_pq_len != 32u) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        clearOsslErrors();
        return SILENT_ERR_DECRYPT_FAILED;
    }

    /* 2. X25519 ECDH with ephemeral peer key (reject all-zero shared secret) */
    Key eph_pub(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                            kem_ct + SILENT_KEM_PQ_CT_LEN,
                                            SILENT_KEM_EC_CT_LEN),
                EVP_PKEY_free);
    KeyCtx dctx(eph_pub ? EVP_PKEY_CTX_new(id->x25519_key.get(), nullptr) : nullptr,
                EVP_PKEY_CTX_free);
    size_t ss_ec_len = 32u;
    if (!eph_pub || !dctx ||
        EVP_PKEY_derive_init(dctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(dctx.get(), eph_pub.get()) != 1 ||
        EVP_PKEY_derive(dctx.get(), ss + 32u, &ss_ec_len) != 1 ||
        ss_ec_len != 32u ||
        isAllZero(ss + 32u, 32u)) {
        OPENSSL_cleanse(ss, SILENT_SS_LEN);
        clearOsslErrors();
        return SILENT_ERR_DECRYPT_FAILED;
    }

    return SILENT_OK;
}

silent_status ops_random_bytes(void *ctx, uint8_t *buf, size_t len) noexcept {
    (void)ctx;
    if (len == 0u) {
        return SILENT_OK;
    }
    if (!buf || len > static_cast<size_t>(SILENT_MAX_PLAINTEXT)) {
        return SILENT_ERR_BAD_ARG;
    }
    if (RAND_bytes(buf, static_cast<int>(len)) != 1) {
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

silent_status ops_hkdf_sha512(void *ctx,
                              const uint8_t *salt, size_t salt_len,
                              const uint8_t *ikm, size_t ikm_len,
                              const silent_chunk *info_chunks, size_t n_info_chunks,
                              uint8_t *out, size_t out_len) noexcept {
    (void)ctx;
    uint8_t info_buf[kMaxHkdfInfoLen];
    size_t info_len = 0u;
    for (size_t i = 0u; i < n_info_chunks; ++i) {
        if (info_chunks[i].len == 0u) {
            continue;
        }
        if (!info_chunks[i].data || info_chunks[i].len > kMaxHkdfInfoLen - info_len) {
            return SILENT_ERR_BAD_ARG;
        }
        std::memcpy(info_buf + info_len, info_chunks[i].data, info_chunks[i].len);
        info_len += info_chunks[i].len;
    }

    Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    KdfCtx kctx(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr, EVP_KDF_CTX_free);
    if (!kctx) {
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }

    char digest_name[] = "SHA512";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0u),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            const_cast<uint8_t *>(ikm), ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            const_cast<uint8_t *>(salt), salt_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            info_buf, info_len),
        OSSL_PARAM_construct_end()
    };

    if (EVP_KDF_derive(kctx.get(), out, out_len, params) != 1) {
        OPENSSL_cleanse(out, out_len);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

silent_status ops_sha512(void *ctx,
                         const silent_chunk *chunks, size_t n_chunks,
                         uint8_t out[SILENT_DIGEST_LEN]) noexcept {
    (void)ctx;
    MdCtx mctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!mctx || EVP_DigestInit_ex(mctx.get(), EVP_sha512(), nullptr) != 1) {
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    for (size_t i = 0u; i < n_chunks; ++i) {
        if (chunks[i].len == 0u) {
            continue;
        }
        if (!chunks[i].data ||
            EVP_DigestUpdate(mctx.get(), chunks[i].data, chunks[i].len) != 1) {
            clearOsslErrors();
            return SILENT_ERR_CRYPTO;
        }
    }
    unsigned int md_len = 0u;
    if (EVP_DigestFinal_ex(mctx.get(), out, &md_len) != 1 ||
        md_len != SILENT_DIGEST_LEN) {
        OPENSSL_cleanse(out, SILENT_DIGEST_LEN);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

silent_status ops_aead_common(bool encrypt,
                              const uint8_t key[SILENT_AEAD_KEY_LEN],
                              const uint8_t iv[SILENT_IV_LEN],
                              const silent_chunk *aad_chunks, size_t n_aad_chunks,
                              const uint8_t *in, size_t len,
                              uint8_t *out, uint8_t tag[SILENT_TAG_LEN]) noexcept {
    if (len > SILENT_MAX_PLAINTEXT) {
        return SILENT_ERR_BAD_ARG;
    }
    CipherCtx cctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!cctx ||
        EVP_CipherInit_ex(cctx.get(), EVP_aes_256_gcm(), nullptr,
                          nullptr, nullptr, encrypt ? 1 : 0) != 1 ||
        EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(SILENT_IV_LEN), nullptr) != 1 ||
        EVP_CipherInit_ex(cctx.get(), nullptr, nullptr, key, iv,
                          encrypt ? 1 : 0) != 1) {
        clearOsslErrors();
        return encrypt ? SILENT_ERR_CRYPTO : SILENT_ERR_DECRYPT_FAILED;
    }

    int n = 0;
    for (size_t i = 0u; i < n_aad_chunks; ++i) {
        if (aad_chunks[i].len == 0u) {
            continue;
        }
        if (!aad_chunks[i].data || aad_chunks[i].len > SILENT_MAX_PLAINTEXT ||
            EVP_CipherUpdate(cctx.get(), nullptr, &n,
                             aad_chunks[i].data,
                             static_cast<int>(aad_chunks[i].len)) != 1) {
            clearOsslErrors();
            return encrypt ? SILENT_ERR_CRYPTO : SILENT_ERR_DECRYPT_FAILED;
        }
    }

    if (len > 0u) {
        if (!in || !out) {
            return SILENT_ERR_BAD_ARG;
        }
        int outl = 0;
        if (EVP_CipherUpdate(cctx.get(), out, &outl,
                             in, static_cast<int>(len)) != 1 ||
            outl != static_cast<int>(len)) {
            if (!encrypt) OPENSSL_cleanse(out, len);
            clearOsslErrors();
            return encrypt ? SILENT_ERR_CRYPTO : SILENT_ERR_DECRYPT_FAILED;
        }
    }

    if (!encrypt) {
        if (EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_TAG,
                                static_cast<int>(SILENT_TAG_LEN),
                                const_cast<uint8_t *>(tag)) != 1) {
            if (out && len > 0u) OPENSSL_cleanse(out, len);
            clearOsslErrors();
            return SILENT_ERR_DECRYPT_FAILED;
        }
    }

    uint8_t final_buf[16] = {};
    int final_len = 0;
    if (EVP_CipherFinal_ex(cctx.get(), final_buf, &final_len) != 1 ||
        final_len != 0) {
        OPENSSL_cleanse(final_buf, sizeof(final_buf));
        if (!encrypt && out && len > 0u) OPENSSL_cleanse(out, len);
        clearOsslErrors();
        return encrypt ? SILENT_ERR_CRYPTO : SILENT_ERR_DECRYPT_FAILED;
    }

    if (encrypt) {
        if (EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_GET_TAG,
                                static_cast<int>(SILENT_TAG_LEN), tag) != 1) {
            clearOsslErrors();
            return SILENT_ERR_CRYPTO;
        }
    }
    return SILENT_OK;
}

silent_status ops_aead_seal(void *ctx,
                            const uint8_t key[SILENT_AEAD_KEY_LEN],
                            const uint8_t iv[SILENT_IV_LEN],
                            const silent_chunk *aad_chunks, size_t n_aad_chunks,
                            const uint8_t *pt, size_t pt_len,
                            uint8_t *ct, uint8_t tag[SILENT_TAG_LEN]) noexcept {
    (void)ctx;
    return ops_aead_common(true, key, iv, aad_chunks, n_aad_chunks,
                           pt, pt_len, ct, tag);
}

silent_status ops_aead_open(void *ctx,
                            const uint8_t key[SILENT_AEAD_KEY_LEN],
                            const uint8_t iv[SILENT_IV_LEN],
                            const silent_chunk *aad_chunks, size_t n_aad_chunks,
                            const uint8_t *ct, size_t ct_len,
                            const uint8_t tag[SILENT_TAG_LEN],
                            uint8_t *pt) noexcept {
    (void)ctx;
    return ops_aead_common(false, key, iv, aad_chunks, n_aad_chunks,
                           ct, ct_len, pt, const_cast<uint8_t *>(tag));
}

silent_status ops_sig_sign(void *ctx, uint8_t suite,
                           const char *context_str, size_t context_str_len,
                           const uint8_t digest[SILENT_DIGEST_LEN],
                           uint8_t *sig, size_t sig_len) noexcept {
    const auto *id = static_cast<const silent_identity *>(ctx);
    if (!id || !id->sig_key || id->suite != suite) {
        return SILENT_ERR_BAD_ARG;
    }

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            const_cast<char *>(context_str), context_str_len),
        OSSL_PARAM_construct_end()
    };

    MdCtx mctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    size_t actual_len = sig_len;
    if (!mctx ||
        EVP_DigestSignInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr,
                              id->sig_key.get(), params) != 1 ||
        EVP_DigestSign(mctx.get(), sig, &actual_len,
                       digest, SILENT_DIGEST_LEN) != 1 ||
        actual_len != sig_len) {
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    return SILENT_OK;
}

silent_status ops_sig_verify(void *ctx,
                             const uint8_t *pub, size_t pub_len,
                             const char *context_str, size_t context_str_len,
                             const uint8_t digest[SILENT_DIGEST_LEN],
                             const uint8_t *sig, size_t sig_len) noexcept {
    (void)ctx;
    if (!pub || pub_len <= kSigPubOffset) {
        return SILENT_ERR_BAD_KEY;
    }
    Key sig_pub = importSigPublic(pub[0], pub + kSigPubOffset,
                                  pub_len - kSigPubOffset);
    if (!sig_pub) {
        return SILENT_ERR_BAD_KEY;
    }

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            const_cast<char *>(context_str), context_str_len),
        OSSL_PARAM_construct_end()
    };

    MdCtx mctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!mctx ||
        EVP_DigestVerifyInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr,
                                sig_pub.get(), params) != 1 ||
        EVP_DigestVerify(mctx.get(), sig, sig_len,
                         digest, SILENT_DIGEST_LEN) != 1) {
        clearOsslErrors();
        return SILENT_ERR_AUTH_FAILED;
    }
    return SILENT_OK;
}

silent_ops makeOps(const silent_identity *id) noexcept {
    silent_ops ops{};
    ops.ctx          = const_cast<silent_identity *>(id);
    ops.validate_pub = ops_validate_pub;
    ops.kem_encaps   = ops_kem_encaps;
    ops.kem_decaps   = ops_kem_decaps;
    ops.random_bytes = ops_random_bytes;
    ops.hkdf_sha512  = ops_hkdf_sha512;
    ops.sha512       = ops_sha512;
    ops.aead_seal    = ops_aead_seal;
    ops.aead_open    = ops_aead_open;
    ops.sig_sign     = ops_sig_sign;
    ops.sig_verify   = ops_sig_verify;
    ops.cleanse      = OPENSSL_cleanse;
    return ops;
}

} // namespace

extern "C" {

SILENT_API uint32_t silent_version(void) {
    return SILENT_VERSION;
}

SILENT_API silent_status silent_generate(uint8_t suite,
                                         uint8_t *secret, size_t secret_cap,
                                         size_t *secret_len) {
    if (secret_len != nullptr) {
        *secret_len = 0u;
    }
    silent_suite_info info;
    silent_status st = silent_get_suite_info(suite, &info);
    if (st != SILENT_OK) {
        return st;
    }
    if (secret == nullptr) {
        return SILENT_ERR_BAD_ARG;
    }
    if (secret_cap < info.secret_len) {
        return SILENT_ERR_BUFFER_TOO_SMALL;
    }
    secret[0] = info.suite;
    if (RAND_priv_bytes(secret + 1u, static_cast<int>(info.secret_len - 1u)) != 1) {
        OPENSSL_cleanse(secret, info.secret_len);
        clearOsslErrors();
        return SILENT_ERR_CRYPTO;
    }
    if (secret_len != nullptr) {
        *secret_len = info.secret_len;
    }
    return SILENT_OK;
}

SILENT_API silent_status silent_identity_create(const uint8_t *secret,
                                                size_t secret_len,
                                                silent_identity **out) {
    if (out == nullptr) {
        return SILENT_ERR_BAD_ARG;
    }
    *out = nullptr;
    if (secret == nullptr || secret_len == 0u) {
        return SILENT_ERR_BAD_ARG;
    }

    silent_suite_info info;
    silent_status st = silent_get_suite_info(secret[0], &info);
    if (st != SILENT_OK) {
        return st;
    }
    if (secret_len != info.secret_len) {
        return SILENT_ERR_BAD_KEY;
    }

    std::unique_ptr<silent_identity> id(new (std::nothrow) silent_identity());
    if (!id) {
        return SILENT_ERR_OOM;
    }

    id->suite = info.suite;
    id->pub_len = info.public_len;
    id->pub_bundle[0] = info.suite;

    /* 1. ML-KEM-768 keypair */
    id->mlkem_key = importMlKemPrivate(secret + kKemSeedOffset);
    if (!id->mlkem_key ||
        !exportOctetPub(id->mlkem_key.get(),
                        id->pub_bundle.data() + kKemPubOffset,
                        SILENT_KEM_PQ_PUB_LEN)) {
        return SILENT_ERR_BAD_KEY;
    }

    /* 2. X25519 keypair */
    id->x25519_key = importX25519Private(secret + kX25519PrivOffset);
    size_t x_pub_len = SILENT_KEM_EC_PUB_LEN;
    if (!id->x25519_key ||
        EVP_PKEY_get_raw_public_key(id->x25519_key.get(),
                                    id->pub_bundle.data() + kX25519PubOffset,
                                    &x_pub_len) != 1 ||
        x_pub_len != SILENT_KEM_EC_PUB_LEN ||
        !importX25519Public(id->pub_bundle.data() + kX25519PubOffset)) {
        clearOsslErrors();
        return SILENT_ERR_BAD_KEY;
    }

    /* 3. Suite-specific signature keypair */
    if (info.suite == static_cast<uint8_t>(SILENT_SUITE_HYBRID_MLDSA)) {
        id->sig_key = importMlDsaPrivate(secret + kSigSeedOffset);
        if (!id->sig_key ||
            !exportOctetPub(id->sig_key.get(),
                            id->pub_bundle.data() + kSigPubOffset,
                            kMlDsaPubLen)) {
            return SILENT_ERR_BAD_KEY;
        }
    } else if (info.suite == static_cast<uint8_t>(SILENT_SUITE_HYBRID_SLHDSA)) {
        id->sig_key = importSlhDsaPrivate(secret + kSigSeedOffset);
        if (!id->sig_key ||
            !exportOctetPub(id->sig_key.get(),
                            id->pub_bundle.data() + kSigPubOffset,
                            kSlhDsaPubLen)) {
            return SILENT_ERR_BAD_KEY;
        }
    } else {
        return SILENT_ERR_BAD_SUITE;
    }

    *out = id.release();
    return SILENT_OK;
}

SILENT_API void silent_identity_free(silent_identity *id) {
    delete id;
}

SILENT_API uint8_t silent_identity_suite(const silent_identity *id) {
    return id ? id->suite : 0u;
}

SILENT_API silent_status silent_identity_public(const silent_identity *id,
                                                uint8_t *pub, size_t pub_cap,
                                                size_t *pub_len) {
    if (pub_len != nullptr) {
        *pub_len = 0u;
    }
    if (id == nullptr || pub == nullptr) {
        return SILENT_ERR_BAD_ARG;
    }
    if (pub_cap < id->pub_len) {
        return SILENT_ERR_BUFFER_TOO_SMALL;
    }
    std::memcpy(pub, id->pub_bundle.data(), id->pub_len);
    if (pub_len != nullptr) {
        *pub_len = id->pub_len;
    }
    return SILENT_OK;
}

SILENT_API silent_status silent_public_validate(const uint8_t *pub, size_t pub_len) {
    return ops_validate_pub(nullptr, pub, pub_len);
}

SILENT_API silent_status silent_auth_sign(const silent_identity *id,
                                          uint8_t purpose,
                                          const uint8_t *alias, size_t alias_len,
                                          const uint8_t *nonce, size_t nonce_len,
                                          uint8_t *sig, size_t sig_cap,
                                          size_t *sig_len) {
    if (sig_len != nullptr) {
        *sig_len = 0u;
    }
    if (id == nullptr) {
        return SILENT_ERR_BAD_ARG;
    }
    silent_ops ops = makeOps(id);
    return silent_core_auth_sign(&ops, id->pub_bundle.data(), id->pub_len,
                                 purpose, alias, alias_len, nonce, nonce_len,
                                 sig, sig_cap, sig_len);
}

SILENT_API silent_status silent_auth_verify(const uint8_t *pub, size_t pub_len,
                                            uint8_t purpose,
                                            const uint8_t *alias, size_t alias_len,
                                            const uint8_t *nonce, size_t nonce_len,
                                            const uint8_t *sig, size_t sig_len) {
    silent_ops ops = makeOps(nullptr);
    return silent_core_auth_verify(&ops, pub, pub_len,
                                   purpose, alias, alias_len, nonce, nonce_len,
                                   sig, sig_len);
}

SILENT_API silent_status silent_seal(const silent_identity *id,
                                     const uint8_t *recipient_pub,
                                     size_t recipient_pub_len,
                                     uint8_t context,
                                     const uint8_t *msg, size_t msg_len,
                                     uint8_t *out, size_t out_cap,
                                     size_t *out_len) {
    if (out_len != nullptr) {
        *out_len = 0u;
    }
    if (id == nullptr) {
        return SILENT_ERR_BAD_ARG;
    }
    silent_ops ops = makeOps(id);
    return silent_core_seal(&ops, id->pub_bundle.data(), id->pub_len,
                            recipient_pub, recipient_pub_len,
                            context, msg, msg_len, out, out_cap, out_len);
}

SILENT_API silent_status silent_open(const silent_identity *id,
                                     const uint8_t *sender_pub,
                                     size_t sender_pub_len,
                                     uint8_t context,
                                     const uint8_t *env, size_t env_len,
                                     uint8_t *out, size_t out_cap,
                                     size_t *out_len) {
    if (out_len != nullptr) {
        *out_len = 0u;
    }
    if (id == nullptr) {
        return SILENT_ERR_BAD_ARG;
    }
    silent_ops ops = makeOps(id);
    return silent_core_open(&ops, id->pub_bundle.data(), id->pub_len,
                            sender_pub, sender_pub_len,
                            context, env, env_len, out, out_cap, out_len);
}

} // extern "C"
