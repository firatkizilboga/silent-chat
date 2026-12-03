/*
 * Comprehensive C++17 Security, Functional, Negative, and Concurrency Test Suite
 * for libsilent (compiled with -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined).
 */
#include "silent.h"
#include "silent_core.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>

namespace {

int g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

#define CHECK_OSSL_CLEAN()                                                        \
    do {                                                                          \
        unsigned long err_code__ = ERR_peek_error();                              \
        if (err_code__ != 0ul) {                                                  \
            char err_buf__[256];                                                  \
            ERR_error_string_n(err_code__, err_buf__, sizeof(err_buf__));         \
            std::fprintf(stderr, "FAIL [%s:%d]: OpenSSL error queue not empty: %s\n", \
                         __FILE__, __LINE__, err_buf__);                          \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

struct IdentityPtr {
    silent_identity *ptr = nullptr;
    IdentityPtr() = default;
    explicit IdentityPtr(silent_identity *p) : ptr(p) {}
    ~IdentityPtr() { silent_identity_free(ptr); }
    IdentityPtr(const IdentityPtr &) = delete;
    IdentityPtr &operator=(const IdentityPtr &) = delete;
    IdentityPtr(IdentityPtr &&o) noexcept : ptr(o.ptr) { o.ptr = nullptr; }
    IdentityPtr &operator=(IdentityPtr &&o) noexcept {
        if (this != &o) {
            silent_identity_free(ptr);
            ptr = o.ptr;
            o.ptr = nullptr;
        }
        return *this;
    }
};

struct GeneratedIdentity {
    uint8_t suite = 0;
    silent_suite_info info{};
    std::vector<uint8_t> secret;
    std::vector<uint8_t> pub;
    IdentityPtr id;
};

GeneratedIdentity makeIdentity(uint8_t suite) {
    GeneratedIdentity g;
    g.suite = suite;
    CHECK(silent_get_suite_info(suite, &g.info) == SILENT_OK);
    g.secret.resize(g.info.secret_len);
    size_t slen = 0;
    CHECK(silent_generate(suite, g.secret.data(), g.secret.size(), &slen) == SILENT_OK);
    CHECK(slen == g.info.secret_len);
    CHECK(g.secret[0] == suite);

    silent_identity *raw = nullptr;
    CHECK(silent_identity_create(g.secret.data(), g.secret.size(), &raw) == SILENT_OK);
    CHECK(raw != nullptr);
    g.id = IdentityPtr(raw);
    CHECK(silent_identity_suite(g.id.ptr) == suite);

    g.pub.resize(g.info.public_len);
    size_t plen = 0;
    CHECK(silent_identity_public(g.id.ptr, g.pub.data(), g.pub.size(), &plen) == SILENT_OK);
    CHECK(plen == g.info.public_len);
    CHECK(g.pub[0] == suite);
    CHECK(silent_public_validate(g.pub.data(), g.pub.size()) == SILENT_OK);
    CHECK_OSSL_CLEAN();
    return g;
}

bool allZero(const std::vector<uint8_t> &v) {
    return std::all_of(v.begin(), v.end(), [](uint8_t b) { return b == 0u; });
}

void testVersionAndSuiteInfo() {
    std::printf("  [1] version & suite info...\n");
    CHECK(silent_version() == SILENT_VERSION);
    CHECK(silent_identity_suite(nullptr) == 0u);
    silent_identity_free(nullptr); /* NULL-safe */

    silent_suite_info info{};
    CHECK(silent_get_suite_info(SILENT_SUITE_HYBRID_MLDSA, nullptr) == SILENT_ERR_BAD_ARG);

    CHECK(silent_get_suite_info(SILENT_SUITE_HYBRID_MLDSA, &info) == SILENT_OK);
    CHECK(info.suite == 1u);
    CHECK(info.secret_len == SILENT_SUITE1_SECRET);
    CHECK(info.public_len == SILENT_SUITE1_PUBLIC);
    CHECK(info.kem_ct_len == SILENT_KEM_CT_LEN);
    CHECK(info.sig_len == SILENT_SUITE1_SIGNATURE);
    CHECK(info.overhead == SILENT_SUITE1_OVERHEAD);

    CHECK(silent_get_suite_info(SILENT_SUITE_HYBRID_SLHDSA, &info) == SILENT_OK);
    CHECK(info.suite == 2u);
    CHECK(info.secret_len == SILENT_SUITE2_SECRET);
    CHECK(info.public_len == SILENT_SUITE2_PUBLIC);
    CHECK(info.kem_ct_len == SILENT_KEM_CT_LEN);
    CHECK(info.sig_len == SILENT_SUITE2_SIGNATURE);
    CHECK(info.overhead == SILENT_SUITE2_OVERHEAD);

    for (uint8_t bad : {uint8_t(0), uint8_t(3), uint8_t(42), uint8_t(255)}) {
        info.suite = 0xAA;
        info.overhead = 0xAA;
        CHECK(silent_get_suite_info(bad, &info) == SILENT_ERR_BAD_SUITE);
        CHECK(info.suite == 0u && info.overhead == 0u && info.secret_len == 0u);
    }

    /* Bad generate / identity_create / identity_public args */
    std::vector<uint8_t> buf(SILENT_MAX_SECRET);
    size_t out_len = 123;
    CHECK(silent_generate(0, buf.data(), buf.size(), &out_len) == SILENT_ERR_BAD_SUITE);
    CHECK(out_len == 0u);
    CHECK(silent_generate(SILENT_SUITE_DEFAULT, nullptr, buf.size(), &out_len) == SILENT_ERR_BAD_ARG);
    CHECK(silent_generate(SILENT_SUITE_DEFAULT, buf.data(), SILENT_SUITE2_SECRET - 1u, &out_len) == SILENT_ERR_BUFFER_TOO_SMALL);

    silent_identity *id = nullptr;
    CHECK(silent_identity_create(buf.data(), buf.size(), nullptr) == SILENT_ERR_BAD_ARG);
    CHECK(silent_identity_create(nullptr, 10, &id) == SILENT_ERR_BAD_ARG);
    CHECK(silent_identity_create(buf.data(), 0, &id) == SILENT_ERR_BAD_ARG);
    buf[0] = 99;
    CHECK(silent_identity_create(buf.data(), buf.size(), &id) == SILENT_ERR_BAD_SUITE);
    buf[0] = SILENT_SUITE_HYBRID_MLDSA;
    CHECK(silent_identity_create(buf.data(), SILENT_SUITE1_SECRET - 1u, &id) == SILENT_ERR_BAD_KEY);
    CHECK(id == nullptr);
    CHECK_OSSL_CLEAN();
}

void testDeterministicReimport() {
    std::printf("  [2] deterministic re-import from seed (Suite 1 & Suite 2)...\n");
    for (uint8_t suite : {uint8_t(SILENT_SUITE_HYBRID_MLDSA), uint8_t(SILENT_SUITE_HYBRID_SLHDSA)}) {
        GeneratedIdentity g1 = makeIdentity(suite);
        silent_identity *raw2 = nullptr;
        CHECK(silent_identity_create(g1.secret.data(), g1.secret.size(), &raw2) == SILENT_OK);
        IdentityPtr id2(raw2);

        std::vector<uint8_t> pub2(g1.info.public_len);
        size_t plen = 0;
        CHECK(silent_identity_public(id2.ptr, pub2.data(), pub2.size(), &plen) == SILENT_OK);
        CHECK(plen == g1.pub.size());
        CHECK(pub2 == g1.pub);

        /* Bad cap on silent_identity_public */
        CHECK(silent_identity_public(id2.ptr, pub2.data(), g1.info.public_len - 1u, &plen) == SILENT_ERR_BUFFER_TOO_SMALL);
        CHECK(plen == 0u);
        CHECK(silent_identity_public(nullptr, pub2.data(), pub2.size(), &plen) == SILENT_ERR_BAD_ARG);
        CHECK(silent_identity_public(id2.ptr, nullptr, pub2.size(), &plen) == SILENT_ERR_BAD_ARG);

        /* Cross-seal/open between original and re-imported handle */
        const uint8_t msg[] = {'r', 'e', 'i', 'm', 'p', 'o', 'r', 't'};
        std::vector<uint8_t> env(g1.info.overhead + sizeof(msg));
        size_t env_len = 0;
        CHECK(silent_seal(g1.id.ptr, pub2.data(), pub2.size(), 3, msg, sizeof(msg),
                          env.data(), env.size(), &env_len) == SILENT_OK);
        std::vector<uint8_t> pt(sizeof(msg));
        size_t pt_len = 0;
        CHECK(silent_open(id2.ptr, g1.pub.data(), g1.pub.size(), 3, env.data(), env_len,
                          pt.data(), pt.size(), &pt_len) == SILENT_OK);
        CHECK(pt_len == sizeof(msg) && std::memcmp(pt.data(), msg, sizeof(msg)) == 0);
        CHECK_OSSL_CLEAN();
    }
}

void runRoundtrip(const GeneratedIdentity &sender, const GeneratedIdentity &recipient,
                  uint8_t ctx, const std::vector<uint8_t> &payload,
                  bool allow_null_zero) {
    std::vector<uint8_t> env(sender.info.overhead + payload.size());
    size_t env_len = 0;
    const uint8_t *msg_ptr = (payload.empty() && allow_null_zero) ? nullptr : payload.data();
    CHECK(silent_seal(sender.id.ptr, recipient.pub.data(), recipient.pub.size(),
                      ctx, msg_ptr, payload.size(),
                      env.data(), env.size(), &env_len) == SILENT_OK);
    CHECK(env_len == sender.info.overhead + payload.size());

    /* Verify exact magic bytes at offset sig_len */
    CHECK(env[sender.info.sig_len + 0u] == 'S');
    CHECK(env[sender.info.sig_len + 1u] == 'C');
    CHECK(env[sender.info.sig_len + 2u] == 2u);
    CHECK(env[sender.info.sig_len + 3u] == sender.suite);

    std::vector<uint8_t> pt(payload.size());
    uint8_t *out_ptr = (payload.empty() && allow_null_zero) ? nullptr : pt.data();
    size_t out_cap = (payload.empty() && allow_null_zero) ? 0u : pt.size();
    size_t pt_len = 999u;
    CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                      ctx, env.data(), env_len,
                      out_ptr, out_cap, &pt_len) == SILENT_OK);
    CHECK(pt_len == payload.size());
    if (!payload.empty()) {
        CHECK(pt == payload);
    }
    CHECK_OSSL_CLEAN();
}

void testRoundtrips(const GeneratedIdentity &s1a, const GeneratedIdentity &s1b,
                    const GeneratedIdentity &s2a, const GeneratedIdentity &s2b) {
    std::printf("  [3] seal/open roundtrips (S1->S1, S2->S2, S1->S2, S2->S1, 0B/NULL, 1B, 64KB)...\n");

    std::vector<uint8_t> empty;
    std::vector<uint8_t> one_byte = {0x42u};
    std::vector<uint8_t> big64k(65536u);
    for (size_t i = 0; i < big64k.size(); ++i) {
        big64k[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }

    /* Suite 1 -> 1, Suite 2 -> 2, Suite 1 -> 2, Suite 2 -> 1 */
    runRoundtrip(s1a, s1b, 1, empty, false);
    runRoundtrip(s1a, s1b, 1, empty, true);
    runRoundtrip(s1a, s1b, 1, one_byte, false);
    runRoundtrip(s1a, s1b, 2, big64k, false);

    runRoundtrip(s2a, s2b, 1, empty, false);
    runRoundtrip(s2a, s2b, 1, empty, true);
    runRoundtrip(s2a, s2b, 1, one_byte, false);
    runRoundtrip(s2a, s2b, 2, big64k, false);

    runRoundtrip(s1a, s2b, 1, one_byte, false);
    runRoundtrip(s1a, s2b, 2, big64k, false);

    runRoundtrip(s2a, s1b, 1, one_byte, false);
    runRoundtrip(s2a, s1b, 2, big64k, false);

    /* Self-sync (context 3) */
    runRoundtrip(s1a, s1a, 3, big64k, false);
    runRoundtrip(s2a, s2a, 3, big64k, false);
}

void testTamperAndVerifyBeforeDecrypt(const GeneratedIdentity &sender,
                                      const GeneratedIdentity &recipient,
                                      const GeneratedIdentity &other_sender,
                                      const GeneratedIdentity &other_recipient) {
    std::vector<uint8_t> payload(256u);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(i);
    }

    std::vector<uint8_t> env(sender.info.overhead + payload.size());
    size_t env_len = 0;
    CHECK(silent_seal(sender.id.ptr, recipient.pub.data(), recipient.pub.size(),
                      1, payload.data(), payload.size(),
                      env.data(), env.size(), &env_len) == SILENT_OK);

    const size_t sig_off   = 0u;
    const size_t magic_off = sender.info.sig_len;
    const size_t pq_ct_off = magic_off + SILENT_MAGIC_LEN;
    const size_t ec_ct_off = pq_ct_off + SILENT_KEM_PQ_CT_LEN;
    const size_t iv_off    = ec_ct_off + SILENT_KEM_EC_CT_LEN;
    const size_t ct_off    = iv_off + SILENT_IV_LEN;
    const size_t tag_off   = ct_off + payload.size();

    std::vector<size_t> tamper_offsets = {
        sig_off, sig_off + sender.info.sig_len / 2u, sender.info.sig_len - 1u,
        magic_off + 0u, magic_off + 1u, magic_off + 2u, magic_off + 3u,
        pq_ct_off, pq_ct_off + 500u, pq_ct_off + SILENT_KEM_PQ_CT_LEN - 1u,
        ec_ct_off, ec_ct_off + SILENT_KEM_EC_CT_LEN - 1u,
        iv_off, iv_off + SILENT_IV_LEN - 1u,
        ct_off, ct_off + payload.size() / 2u, ct_off + payload.size() - 1u,
        tag_off, tag_off + SILENT_TAG_LEN - 1u
    };

    for (size_t off : tamper_offsets) {
        std::vector<uint8_t> mutated = env;
        mutated[off] ^= 0x01u; /* 1-bit forgery */

        std::vector<uint8_t> out(payload.size(), 0xA5u);
        size_t out_len = 999u;
        silent_status st = silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                                       1, mutated.data(), mutated.size(),
                                       out.data(), out.size(), &out_len);
        /* MUST fail with SILENT_ERR_AUTH_FAILED (verify-before-decrypt!) and zero out! */
        CHECK(st == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u);
        CHECK(allZero(out));
        CHECK_OSSL_CLEAN();
    }

    /* Wrong context */
    {
        std::vector<uint8_t> out(payload.size(), 0xA5u);
        size_t out_len = 999u;
        CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          2, env.data(), env.size(),
                          out.data(), out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u && allZero(out));
        CHECK_OSSL_CLEAN();
    }

    /* Wrong sender pub */
    {
        std::vector<uint8_t> out(payload.size(), 0xA5u);
        size_t out_len = 999u;
        CHECK(silent_open(recipient.id.ptr, other_sender.pub.data(), other_sender.pub.size(),
                          1, env.data(), env.size(),
                          out.data(), out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u && allZero(out));
        CHECK_OSSL_CLEAN();
    }

    /* Wrong recipient identity */
    {
        std::vector<uint8_t> out(payload.size(), 0xA5u);
        size_t out_len = 999u;
        CHECK(silent_open(other_recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          1, env.data(), env.size(),
                          out.data(), out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u && allZero(out));
        CHECK_OSSL_CLEAN();
    }

    /* Truncated & oversized envelopes */
    {
        std::vector<uint8_t> out(payload.size(), 0xA5u);
        size_t out_len = 999u;
        CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          1, env.data(), sender.info.overhead - 1u,
                          out.data(), out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u);
        CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          1, env.data(), 0u,
                          out.data(), out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          1, env.data(), sender.info.overhead + SILENT_MAX_PLAINTEXT + 1u,
                          out.data(), out.size(), &out_len) == SILENT_ERR_BAD_ARG);
        /* Buffer too small */
        CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          1, env.data(), env.size(),
                          out.data(), payload.size() - 1u, &out_len) == SILENT_ERR_BUFFER_TOO_SMALL);
        CHECK(silent_open(recipient.id.ptr, sender.pub.data(), sender.pub.size(),
                          1, env.data(), env.size(),
                          nullptr, payload.size(), &out_len) == SILENT_ERR_BAD_ARG);
        CHECK_OSSL_CLEAN();
    }
}

struct DidCtx {
    uint8_t fixed_kem_ct[SILENT_KEM_CT_LEN]{};
    uint8_t fixed_ss[SILENT_SS_LEN]{};
    bool bypass_sig = false;
};

silent_status didValidate(void *, const uint8_t *, size_t) { return SILENT_OK; }

silent_status didEncaps(void *ctx, const uint8_t *, size_t,
                        uint8_t kem_ct[SILENT_KEM_CT_LEN], uint8_t ss[SILENT_SS_LEN]) {
    auto *c = static_cast<DidCtx *>(ctx);
    std::memcpy(kem_ct, c->fixed_kem_ct, SILENT_KEM_CT_LEN);
    std::memcpy(ss, c->fixed_ss, SILENT_SS_LEN);
    return SILENT_OK;
}

silent_status didDecaps(void *ctx, const uint8_t kem_ct[SILENT_KEM_CT_LEN],
                        uint8_t ss[SILENT_SS_LEN]) {
    auto *c = static_cast<DidCtx *>(ctx);
    if (std::memcmp(kem_ct, c->fixed_kem_ct, SILENT_KEM_CT_LEN) == 0) {
        std::memcpy(ss, c->fixed_ss, SILENT_SS_LEN);
    } else {
        /* ML-KEM implicit rejection: deterministic wrong secret */
        for (size_t i = 0; i < SILENT_SS_LEN; ++i) {
            ss[i] = static_cast<uint8_t>(c->fixed_ss[i] ^ 0xA5u);
        }
    }
    return SILENT_OK;
}

silent_status didRand(void *, uint8_t *buf, size_t len) {
    return RAND_bytes(buf, static_cast<int>(len)) == 1 ? SILENT_OK : SILENT_ERR_CRYPTO;
}

silent_status didHkdf(void *, const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      const silent_chunk *info, size_t n_info,
                      uint8_t *out, size_t out_len) {
    std::vector<uint8_t> flat;
    for (size_t i = 0; i < n_info; ++i) {
        flat.insert(flat.end(), info[i].data, info[i].data + info[i].len);
    }
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX *kctx = kdf ? EVP_KDF_CTX_new(kdf) : nullptr;
    char md[] = "SHA512";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t *>(ikm), ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t *>(salt), salt_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, flat.data(), flat.size()),
        OSSL_PARAM_construct_end()
    };
    int ok = kctx ? EVP_KDF_derive(kctx, out, out_len, params) : 0;
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    if (ok != 1) { ERR_clear_error(); return SILENT_ERR_CRYPTO; }
    return SILENT_OK;
}

silent_status didSha512(void *, const silent_chunk *chunks, size_t n, uint8_t out[SILENT_DIGEST_LEN]) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned int ml = 0;
    int ok = m && EVP_DigestInit_ex(m, EVP_sha512(), nullptr) == 1;
    for (size_t i = 0; ok && i < n; ++i) {
        ok = EVP_DigestUpdate(m, chunks[i].data, chunks[i].len) == 1;
    }
    ok = ok && EVP_DigestFinal_ex(m, out, &ml) == 1 && ml == SILENT_DIGEST_LEN;
    EVP_MD_CTX_free(m);
    if (!ok) { ERR_clear_error(); return SILENT_ERR_CRYPTO; }
    return SILENT_OK;
}

silent_status didAead(bool enc, const uint8_t key[SILENT_AEAD_KEY_LEN],
                      const uint8_t iv[SILENT_IV_LEN],
                      const silent_chunk *aad, size_t n_aad,
                      const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[SILENT_TAG_LEN]) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, outl = 0, fl = 0;
    uint8_t fbuf[16]{};
    bool ok = c &&
        EVP_CipherInit_ex(c, EVP_aes_256_gcm(), nullptr, nullptr, nullptr, enc ? 1 : 0) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, SILENT_IV_LEN, nullptr) == 1 &&
        EVP_CipherInit_ex(c, nullptr, nullptr, key, iv, enc ? 1 : 0) == 1;
    for (size_t i = 0; ok && i < n_aad; ++i) {
        ok = EVP_CipherUpdate(c, nullptr, &n, aad[i].data, static_cast<int>(aad[i].len)) == 1;
    }
    if (ok && len > 0) {
        ok = EVP_CipherUpdate(c, out, &outl, in, static_cast<int>(len)) == 1 && outl == static_cast<int>(len);
    }
    if (ok && !enc) {
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, SILENT_TAG_LEN, const_cast<uint8_t *>(tag)) == 1;
    }
    if (ok) {
        ok = EVP_CipherFinal_ex(c, fbuf, &fl) == 1 && fl == 0;
    }
    if (ok && enc) {
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, SILENT_TAG_LEN, tag) == 1;
    }
    EVP_CIPHER_CTX_free(c);
    if (!ok) { ERR_clear_error(); return enc ? SILENT_ERR_CRYPTO : SILENT_ERR_DECRYPT_FAILED; }
    return SILENT_OK;
}

silent_status didAeadSeal(void *, const uint8_t k[SILENT_AEAD_KEY_LEN], const uint8_t iv[SILENT_IV_LEN],
                          const silent_chunk *aad, size_t n, const uint8_t *pt, size_t len,
                          uint8_t *ct, uint8_t tag[SILENT_TAG_LEN]) {
    return didAead(true, k, iv, aad, n, pt, len, ct, tag);
}

silent_status didAeadOpen(void *, const uint8_t k[SILENT_AEAD_KEY_LEN], const uint8_t iv[SILENT_IV_LEN],
                          const silent_chunk *aad, size_t n, const uint8_t *ct, size_t len,
                          const uint8_t tag[SILENT_TAG_LEN], uint8_t *pt) {
    return didAead(false, k, iv, aad, n, ct, len, pt, const_cast<uint8_t *>(tag));
}

silent_status didSigSign(void *, uint8_t, const char *, size_t,
                         const uint8_t[SILENT_DIGEST_LEN], uint8_t *sig, size_t sig_len) {
    std::memset(sig, 0x55, sig_len);
    return SILENT_OK;
}

silent_status didSigVerify(void *ctx, const uint8_t *, size_t, const char *, size_t,
                           const uint8_t[SILENT_DIGEST_LEN], const uint8_t *, size_t) {
    return static_cast<DidCtx *>(ctx)->bypass_sig ? SILENT_OK : SILENT_ERR_AUTH_FAILED;
}

void testDefenseInDepthAeadAndKdf(const GeneratedIdentity &s1, const GeneratedIdentity &s2) {
    std::printf("  [4b] defense-in-depth (real OpenSSL HKDF+AES-256-GCM+AAD with sig bypassed)...\n");
    DidCtx ctx;
    CHECK(RAND_bytes(ctx.fixed_kem_ct, sizeof(ctx.fixed_kem_ct)) == 1);
    CHECK(RAND_bytes(ctx.fixed_ss, sizeof(ctx.fixed_ss)) == 1);
    ctx.bypass_sig = true;

    silent_ops ops{};
    ops.ctx = &ctx;
    ops.validate_pub = didValidate;
    ops.kem_encaps = didEncaps;
    ops.kem_decaps = didDecaps;
    ops.random_bytes = didRand;
    ops.hkdf_sha512 = didHkdf;
    ops.sha512 = didSha512;
    ops.aead_seal = didAeadSeal;
    ops.aead_open = didAeadOpen;
    ops.sig_sign = didSigSign;
    ops.sig_verify = didSigVerify;
    ops.cleanse = OPENSSL_cleanse;

    std::vector<uint8_t> msg(64u);
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<uint8_t>(i ^ 0x5Au);

    std::vector<uint8_t> env(s1.info.overhead + msg.size());
    size_t env_len = 0;
    CHECK(silent_core_seal(&ops, s1.pub.data(), s1.pub.size(), s2.pub.data(), s2.pub.size(),
                           1, msg.data(), msg.size(), env.data(), env.size(), &env_len) == SILENT_OK);

    /* Sanity: clean open succeeds */
    std::vector<uint8_t> pt(msg.size());
    size_t pt_len = 0;
    CHECK(silent_core_open(&ops, s2.pub.data(), s2.pub.size(), s1.pub.data(), s1.pub.size(),
                           1, env.data(), env_len, pt.data(), pt.size(), &pt_len) == SILENT_OK);
    CHECK(pt == msg);

    /* Even with sig_verify bypassed, tampering kem_ct, iv, ct, tag, context, sender_pub, or recipient_pub
       MUST fail in AES-256-GCM (SILENT_ERR_DECRYPT_FAILED) AND zero out! */
    const size_t magic_off = s1.info.sig_len;
    const size_t kem_off = magic_off + SILENT_MAGIC_LEN;
    const size_t iv_off = kem_off + SILENT_KEM_CT_LEN;
    const size_t ct_off = iv_off + SILENT_IV_LEN;
    const size_t tag_off = ct_off + msg.size();

    for (size_t off : {kem_off, kem_off + 1100u, iv_off, ct_off, ct_off + 31u, tag_off}) {
        std::vector<uint8_t> bad = env;
        bad[off] ^= 0x01u;
        std::vector<uint8_t> out(msg.size(), 0xA5u);
        size_t olen = 99u;
        CHECK(silent_core_open(&ops, s2.pub.data(), s2.pub.size(), s1.pub.data(), s1.pub.size(),
                               1, bad.data(), bad.size(), out.data(), out.size(), &olen) == SILENT_ERR_DECRYPT_FAILED);
        CHECK(olen == 0u && allZero(out));
    }

    /* Wrong context */
    {
        std::vector<uint8_t> out(msg.size(), 0xA5u);
        size_t olen = 99u;
        CHECK(silent_core_open(&ops, s2.pub.data(), s2.pub.size(), s1.pub.data(), s1.pub.size(),
                               2, env.data(), env_len, out.data(), out.size(), &olen) == SILENT_ERR_DECRYPT_FAILED);
        CHECK(olen == 0u && allZero(out));
    }
    /* Mutated sender_pub byte */
    {
        std::vector<uint8_t> bad_sp = s1.pub;
        bad_sp[100u] ^= 0x01u;
        std::vector<uint8_t> out(msg.size(), 0xA5u);
        size_t olen = 99u;
        CHECK(silent_core_open(&ops, s2.pub.data(), s2.pub.size(), bad_sp.data(), bad_sp.size(),
                               1, env.data(), env_len, out.data(), out.size(), &olen) == SILENT_ERR_DECRYPT_FAILED);
        CHECK(olen == 0u && allZero(out));
    }
    /* Mutated recipient_pub byte */
    {
        std::vector<uint8_t> bad_rp = s2.pub;
        bad_rp[100u] ^= 0x01u;
        std::vector<uint8_t> out(msg.size(), 0xA5u);
        size_t olen = 99u;
        CHECK(silent_core_open(&ops, bad_rp.data(), bad_rp.size(), s1.pub.data(), s1.pub.size(),
                               1, env.data(), env_len, out.data(), out.size(), &olen) == SILENT_ERR_DECRYPT_FAILED);
        CHECK(olen == 0u && allZero(out));
    }
    CHECK_OSSL_CLEAN();
}

void testOverlapGeometries(const GeneratedIdentity &s1, const GeneratedIdentity &s2) {
    std::printf("  [5] buffer overlap geometries & adjacent non-overlapping buffers...\n");
    const size_t msg_len = 64u;
    const size_t env_need = s1.info.overhead + msg_len;

    /* Allocate large arena so we can test every overlap geometry cleanly */
    std::vector<uint8_t> arena(env_need + msg_len + 128u, 0x33u);

    auto testSealOverlap = [&](size_t out_off, size_t msg_off) {
        for (size_t i = 0; i < msg_len; ++i) {
            arena[msg_off + i] = static_cast<uint8_t>(i + 1u);
        }
        std::vector<uint8_t> snap(arena.begin() + static_cast<ptrdiff_t>(msg_off),
                                  arena.begin() + static_cast<ptrdiff_t>(msg_off + msg_len));
        size_t out_len = 99u;
        silent_status st = silent_seal(s1.id.ptr, s2.pub.data(), s2.pub.size(), 1,
                                       arena.data() + msg_off, msg_len,
                                       arena.data() + out_off, env_need, &out_len);
        CHECK(st == SILENT_ERR_OVERLAP);
        CHECK(out_len == 0u);
        /* Input msg must remain completely unmodified */
        CHECK(std::memcmp(arena.data() + msg_off, snap.data(), msg_len) == 0);
    };

    /* Identical start */
    testSealOverlap(0u, 0u);
    /* msg starts inside out */
    testSealOverlap(0u, 100u);
    /* 1-byte overlap at end of out */
    testSealOverlap(0u, env_need - 1u);
    /* 1-byte overlap at start of out */
    testSealOverlap(msg_len - 1u, 0u);
    /* out starts inside msg */
    testSealOverlap(10u, 0u);

    /* Adjacent non-overlapping: msg immediately after out, and out immediately after msg */
    {
        std::vector<uint8_t> adj(env_need + msg_len, 0x5Au);
        size_t out_len = 0;
        CHECK(silent_seal(s1.id.ptr, s2.pub.data(), s2.pub.size(), 1,
                          adj.data() + env_need, msg_len,
                          adj.data(), env_need, &out_len) == SILENT_OK);
        CHECK(out_len == env_need);

        /* Now open with overlapping out vs env in every geometry */
        std::vector<uint8_t> env_copy(adj.begin(), adj.begin() + static_cast<ptrdiff_t>(env_need));
        auto testOpenOverlap = [&](size_t env_off, size_t out_off) {
            std::vector<uint8_t> oa(env_need + msg_len + 64u, 0u);
            std::memcpy(oa.data() + env_off, env_copy.data(), env_need);
            size_t pt_len = 99u;
            silent_status st = silent_open(s2.id.ptr, s1.pub.data(), s1.pub.size(), 1,
                                           oa.data() + env_off, env_need,
                                           oa.data() + out_off, msg_len, &pt_len);
            CHECK(st == SILENT_ERR_OVERLAP);
            CHECK(pt_len == 0u);
            CHECK(std::memcmp(oa.data() + env_off, env_copy.data(), env_need) == 0);
        };
        testOpenOverlap(0u, 0u);
        testOpenOverlap(0u, env_need - 1u);
        testOpenOverlap(msg_len - 1u, 0u);
        testOpenOverlap(10u, 0u);

        /* Adjacent non-overlapping open MUST succeed */
        std::vector<uint8_t> oa(env_need + msg_len, 0u);
        std::memcpy(oa.data(), env_copy.data(), env_need);
        size_t pt_len = 0;
        CHECK(silent_open(s2.id.ptr, s1.pub.data(), s1.pub.size(), 1,
                          oa.data(), env_need,
                          oa.data() + env_need, msg_len, &pt_len) == SILENT_OK);
        CHECK(pt_len == msg_len);
        CHECK(std::all_of(oa.begin() + static_cast<ptrdiff_t>(env_need), oa.end(),
                          [](uint8_t b) { return b == 0x5Au; }));
    }

    /* Overlap between out and recipient_pub on seal */
    {
        std::vector<uint8_t> big(env_need, 0u);
        std::memcpy(big.data(), s2.pub.data(), s2.pub.size());
        size_t out_len = 99u;
        CHECK(silent_seal(s1.id.ptr, big.data(), s2.pub.size(), 1,
                          nullptr, 0u, big.data(), env_need, &out_len) == SILENT_ERR_OVERLAP);
        CHECK(out_len == 0u);
    }
    CHECK_OSSL_CLEAN();
}

void testInvalidKeys(const GeneratedIdentity &s1, const GeneratedIdentity &s2) {
    std::printf("  [6] invalid keys (ML-KEM coeff >= 3329, X25519 small-order, bad sig/suite)...\n");

    /* NULL / empty / wrong suite / wrong length */
    CHECK(silent_public_validate(nullptr, 10) == SILENT_ERR_BAD_ARG);
    CHECK(silent_public_validate(s1.pub.data(), 0) == SILENT_ERR_BAD_ARG);
    CHECK(silent_public_validate(s1.pub.data(), s1.pub.size() - 1u) == SILENT_ERR_BAD_KEY);
    CHECK(silent_public_validate(s2.pub.data(), s2.pub.size() - 1u) == SILENT_ERR_BAD_KEY);

    {
        std::vector<uint8_t> bad = s2.pub;
        bad[0] = 0u;
        CHECK(silent_public_validate(bad.data(), bad.size()) == SILENT_ERR_BAD_SUITE);
        bad[0] = 3u;
        CHECK(silent_public_validate(bad.data(), bad.size()) == SILENT_ERR_BAD_SUITE);
        bad[0] = SILENT_SUITE_HYBRID_MLDSA; /* Suite 1 byte with Suite 2 length */
        CHECK(silent_public_validate(bad.data(), bad.size()) == SILENT_ERR_BAD_KEY);
    }

    /* Invalid ML-KEM-768 public key: 12-bit coefficient >= 3329 (0x0D01) */
    for (const auto *g : {&s1, &s2}) {
        std::vector<uint8_t> bad = g->pub;
        bad[1u] = 0xFFu;
        bad[2u] = 0xFFu; /* Two 12-bit coeffs = 4095 >= 3329 */
        CHECK(silent_public_validate(bad.data(), bad.size()) == SILENT_ERR_BAD_KEY);
        CHECK_OSSL_CLEAN();

        /* Must also be rejected by silent_seal BEFORE encapsulation */
        std::vector<uint8_t> out(g->info.overhead + 4u, 0xA5u);
        const uint8_t msg[4] = {1, 2, 3, 4};
        size_t out_len = 99u;
        CHECK(silent_seal(g->id.ptr, bad.data(), bad.size(), 1,
                          msg, sizeof(msg), out.data(), out.size(), &out_len) == SILENT_ERR_BAD_KEY);
        CHECK(out_len == 0u && allZero(out));
        CHECK_OSSL_CLEAN();
    }

    /* RFC 7748 all small-order Curve25519 points (order 1, 2, 4, 8, plus p, p+1) */
    const std::array<std::array<uint8_t, 32>, 7> low_order_points = {{
        /* 0 (order 4 on twist / infinity) */
        {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
         0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        /* 1 (order 4) */
        {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
         0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
        /* 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8) */
        {0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,
         0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00},
        /* 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8) */
        {0x5f,0x9c,0x95,0xbc,0xa3,0x50,0x8c,0x24,0xb1,0xd0,0xb1,0x55,0x9c,0x83,0xef,0x5b,
         0x04,0x44,0x5c,0xc4,0x58,0x1c,0x8e,0x86,0xd8,0x22,0x4e,0xdd,0xd0,0x9f,0x11,0x57},
        /* p - 1 = 2^255 - 20 (order 2) */
        {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        /* p = 2^255 - 19 (= 0 mod p) */
        {0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
        /* p + 1 (= 1 mod p) */
        {0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
    }};

    const size_t x25519_off = 1u + SILENT_KEM_PQ_PUB_LEN;
    for (const auto &pt : low_order_points) {
        std::vector<uint8_t> bad = s2.pub;
        std::memcpy(bad.data() + x25519_off, pt.data(), pt.size());
        CHECK(silent_public_validate(bad.data(), bad.size()) == SILENT_ERR_BAD_KEY);
        CHECK_OSSL_CLEAN();

        std::vector<uint8_t> out(s2.info.overhead + 4u, 0xA5u);
        const uint8_t msg[4] = {1, 2, 3, 4};
        size_t out_len = 99u;
        CHECK(silent_seal(s2.id.ptr, bad.data(), bad.size(), 1,
                          msg, sizeof(msg), out.data(), out.size(), &out_len) == SILENT_ERR_BAD_KEY);
        CHECK(out_len == 0u && allZero(out));
        CHECK_OSSL_CLEAN();
    }
}

void testAuthProtocol(const GeneratedIdentity &s1, const GeneratedIdentity &s2) {
    std::printf("  [7] silent_auth_sign / silent_auth_verify & domain separation...\n");
    const uint8_t alias[] = {'a', 'l', 'i', 'c', 'e'};
    const uint8_t alias2[] = {'b', 'o', 'b', 'b', 'y'};
    const uint8_t nonce[] = {'n', 'o', 'n', 'c', 'e', '-', '1', '2', '3', '4'};
    const uint8_t nonce2[] = {'n', 'o', 'n', 'c', 'e', '-', '9', '9', '9', '9'};

    for (const auto *g : {&s1, &s2}) {
        for (uint8_t purpose : {uint8_t(SILENT_AUTH_REGISTER), uint8_t(SILENT_AUTH_LOGIN)}) {
            std::vector<uint8_t> sig(g->info.sig_len);
            size_t sig_len = 0;
            CHECK(silent_auth_sign(g->id.ptr, purpose, alias, sizeof(alias),
                                   nonce, sizeof(nonce),
                                   sig.data(), sig.size(), &sig_len) == SILENT_OK);
            CHECK(sig_len == g->info.sig_len);

            /* Valid verify */
            CHECK(silent_auth_verify(g->pub.data(), g->pub.size(), purpose,
                                     alias, sizeof(alias), nonce, sizeof(nonce),
                                     sig.data(), sig_len) == SILENT_OK);

            /* Purpose mismatch */
            uint8_t other_purpose = (purpose == SILENT_AUTH_REGISTER) ? SILENT_AUTH_LOGIN : SILENT_AUTH_REGISTER;
            CHECK(silent_auth_verify(g->pub.data(), g->pub.size(), other_purpose,
                                     alias, sizeof(alias), nonce, sizeof(nonce),
                                     sig.data(), sig_len) == SILENT_ERR_AUTH_FAILED);

            /* Alias mismatch */
            CHECK(silent_auth_verify(g->pub.data(), g->pub.size(), purpose,
                                     alias2, sizeof(alias2), nonce, sizeof(nonce),
                                     sig.data(), sig_len) == SILENT_ERR_AUTH_FAILED);

            /* Nonce mismatch */
            CHECK(silent_auth_verify(g->pub.data(), g->pub.size(), purpose,
                                     alias, sizeof(alias), nonce2, sizeof(nonce2),
                                     sig.data(), sig_len) == SILENT_ERR_AUTH_FAILED);

            /* 1-bit signature tamper */
            std::vector<uint8_t> bad_sig = sig;
            bad_sig[sig_len / 2u] ^= 0x01u;
            CHECK(silent_auth_verify(g->pub.data(), g->pub.size(), purpose,
                                     alias, sizeof(alias), nonce, sizeof(nonce),
                                     bad_sig.data(), bad_sig.size()) == SILENT_ERR_AUTH_FAILED);

            /* Wrong sig length */
            CHECK(silent_auth_verify(g->pub.data(), g->pub.size(), purpose,
                                     alias, sizeof(alias), nonce, sizeof(nonce),
                                     sig.data(), sig_len - 1u) == SILENT_ERR_AUTH_FAILED);

            /* Bad pubkey (small-order X25519) rejected BEFORE verify with BAD_KEY */
            std::vector<uint8_t> bad_pub = g->pub;
            std::memset(bad_pub.data() + 1u + SILENT_KEM_PQ_PUB_LEN, 0, SILENT_KEM_EC_PUB_LEN);
            CHECK(silent_auth_verify(bad_pub.data(), bad_pub.size(), purpose,
                                     alias, sizeof(alias), nonce, sizeof(nonce),
                                     sig.data(), sig_len) == SILENT_ERR_BAD_KEY);

            /* Invalid args */
            CHECK(silent_auth_sign(g->id.ptr, 0, alias, sizeof(alias), nonce, sizeof(nonce),
                                   sig.data(), sig.size(), &sig_len) == SILENT_ERR_BAD_ARG);
            CHECK(silent_auth_sign(g->id.ptr, 3, alias, sizeof(alias), nonce, sizeof(nonce),
                                   sig.data(), sig.size(), &sig_len) == SILENT_ERR_BAD_ARG);
            CHECK(silent_auth_sign(g->id.ptr, purpose, alias, 0, nonce, sizeof(nonce),
                                   sig.data(), sig.size(), &sig_len) == SILENT_ERR_BAD_ARG);
            std::vector<uint8_t> long_alias(SILENT_MAX_ALIAS + 1u, 'a');
            CHECK(silent_auth_sign(g->id.ptr, purpose, long_alias.data(), long_alias.size(),
                                   nonce, sizeof(nonce),
                                   sig.data(), sig.size(), &sig_len) == SILENT_ERR_BAD_ARG);
            std::vector<uint8_t> long_nonce(SILENT_MAX_NONCE + 1u, 'n');
            CHECK(silent_auth_sign(g->id.ptr, purpose, alias, sizeof(alias),
                                   long_nonce.data(), long_nonce.size(),
                                   sig.data(), sig.size(), &sig_len) == SILENT_ERR_BAD_ARG);
            CHECK(silent_auth_sign(g->id.ptr, purpose, alias, sizeof(alias),
                                   nonce, sizeof(nonce),
                                   sig.data(), g->info.sig_len - 1u, &sig_len) == SILENT_ERR_BUFFER_TOO_SMALL);
            /* Overlap in auth_sign (sig overlaps alias) */
            std::vector<uint8_t> overlap_buf(g->info.sig_len, 'x');
            CHECK(silent_auth_sign(g->id.ptr, purpose, overlap_buf.data(), 5u,
                                   nonce, sizeof(nonce),
                                   overlap_buf.data(), overlap_buf.size(), &sig_len) == SILENT_ERR_OVERLAP);
            CHECK_OSSL_CLEAN();
        }
    }
}

void testMultithreadedStress(const GeneratedIdentity &s1, const GeneratedIdentity &s2) {
    std::printf("  [8] multithreaded stress test (4 threads sharing const silent_identity*)...\n");
    std::atomic<int> failures{0};
    constexpr int kThreads = 4;
    constexpr int kIters = 12;

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t]() {
            for (int i = 0; i < kIters; ++i) {
                const GeneratedIdentity &sender = ((t + i) % 2 == 0) ? s1 : s2;
                const GeneratedIdentity &recip  = ((t + i) % 2 == 0) ? s2 : s1;
                uint8_t ctx = static_cast<uint8_t>((i % 3) + 1);

                std::vector<uint8_t> msg(32u + static_cast<size_t>(t * 7 + i));
                for (size_t k = 0; k < msg.size(); ++k) {
                    msg[k] = static_cast<uint8_t>((k + t + i) & 0xFFu);
                }

                std::vector<uint8_t> env(sender.info.overhead + msg.size());
                size_t env_len = 0;
                if (silent_seal(sender.id.ptr, recip.pub.data(), recip.pub.size(),
                                ctx, msg.data(), msg.size(),
                                env.data(), env.size(), &env_len) != SILENT_OK) {
                    failures.fetch_add(1);
                    return;
                }

                std::vector<uint8_t> pt(msg.size());
                size_t pt_len = 0;
                if (silent_open(recip.id.ptr, sender.pub.data(), sender.pub.size(),
                                ctx, env.data(), env_len,
                                pt.data(), pt.size(), &pt_len) != SILENT_OK ||
                    pt_len != msg.size() || pt != msg) {
                    failures.fetch_add(1);
                    return;
                }

                /* Also test concurrent auth sign/verify */
                uint8_t alias[8] = {'u', 's', 'e', 'r', static_cast<uint8_t>('0' + t), 0, 0, 0};
                uint8_t nonce[8] = {'n', static_cast<uint8_t>(i), 1, 2, 3, 4, 5, 6};
                std::vector<uint8_t> sig(sender.info.sig_len);
                size_t sig_len = 0;
                if (silent_auth_sign(sender.id.ptr, SILENT_AUTH_LOGIN,
                                     alias, 5u, nonce, sizeof(nonce),
                                     sig.data(), sig.size(), &sig_len) != SILENT_OK ||
                    silent_auth_verify(sender.pub.data(), sender.pub.size(), SILENT_AUTH_LOGIN,
                                       alias, 5u, nonce, sizeof(nonce),
                                       sig.data(), sig_len) != SILENT_OK) {
                    failures.fetch_add(1);
                    return;
                }

                if (ERR_peek_error() != 0ul) {
                    failures.fetch_add(1);
                    return;
                }
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }
    CHECK(failures.load() == 0);
    CHECK_OSSL_CLEAN();
}

} // namespace

int main() {
    std::printf("Running libsilent C++17 security & functional test suite...\n");
    testVersionAndSuiteInfo();
    testDeterministicReimport();

    GeneratedIdentity s1a = makeIdentity(SILENT_SUITE_HYBRID_MLDSA);
    GeneratedIdentity s1b = makeIdentity(SILENT_SUITE_HYBRID_MLDSA);
    GeneratedIdentity s2a = makeIdentity(SILENT_SUITE_HYBRID_SLHDSA);
    GeneratedIdentity s2b = makeIdentity(SILENT_SUITE_HYBRID_SLHDSA);

    testRoundtrips(s1a, s1b, s2a, s2b);

    std::printf("  [4] tamper, verify-before-decrypt & out zeroization (Suite 1 & Suite 2)...\n");
    testTamperAndVerifyBeforeDecrypt(s1a, s1b, s1b, s1a);
    testTamperAndVerifyBeforeDecrypt(s2a, s2b, s2b, s2a);
    testTamperAndVerifyBeforeDecrypt(s1a, s2b, s1b, s2a);
    testTamperAndVerifyBeforeDecrypt(s2a, s1b, s2b, s1a);

    /* Cross-suite wrong sender pub */
    {
        const uint8_t msg[32] = {1,2,3,4,5,6,7,8};
        std::vector<uint8_t> env1(s1a.info.overhead + sizeof(msg));
        size_t len1 = 0;
        CHECK(silent_seal(s1a.id.ptr, s2b.pub.data(), s2b.pub.size(), 1,
                          msg, sizeof(msg), env1.data(), env1.size(), &len1) == SILENT_OK);
        std::vector<uint8_t> out(sizeof(msg), 0xA5u);
        size_t out_len = 99u;
        /* S1 envelope (4493B) opened with S2 pub (overhead 18240B) -> AUTH_FAILED (truncated for S2) */
        CHECK(silent_open(s2b.id.ptr, s2a.pub.data(), s2a.pub.size(), 1,
                          env1.data(), len1, out.data(), out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u);

        std::vector<uint8_t> env2(s2a.info.overhead + sizeof(msg));
        size_t len2 = 0;
        CHECK(silent_seal(s2a.id.ptr, s1b.pub.data(), s1b.pub.size(), 1,
                          msg, sizeof(msg), env2.data(), env2.size(), &len2) == SILENT_OK);
        /* S2 envelope (18272B) opened with S1 pub (overhead 4461B) with big enough out -> AUTH_FAILED + out zeroed */
        std::vector<uint8_t> big_out(len2 - s1a.info.overhead, 0xA5u);
        out_len = 99u;
        CHECK(silent_open(s1b.id.ptr, s1a.pub.data(), s1a.pub.size(), 1,
                          env2.data(), len2, big_out.data(), big_out.size(), &out_len) == SILENT_ERR_AUTH_FAILED);
        CHECK(out_len == 0u && allZero(big_out));
        CHECK_OSSL_CLEAN();
    }

    testDefenseInDepthAeadAndKdf(s1a, s2b);
    testOverlapGeometries(s1a, s2a);
    testInvalidKeys(s1a, s2a);
    testAuthProtocol(s1a, s2a);
    testMultithreadedStress(s1a, s2a);

    std::printf("ALL %d CHECKS PASSED (ASan/UBSan + OpenSSL error queue clean).\n", g_checks);
    return 0;
}
