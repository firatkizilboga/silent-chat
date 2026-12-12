#include "sc_codec.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>

namespace sc {

namespace {

template <class T, void (*Fn)(T *)>
using Handle = std::unique_ptr<T, decltype(Fn)>;

using CipherCtx = Handle<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;
using Kdf       = Handle<EVP_KDF, EVP_KDF_free>;
using KdfCtx    = Handle<EVP_KDF_CTX, EVP_KDF_CTX_free>;

constexpr uint8_t kVaultMagic[4] = { 'S', 'C', 'V', '1' };
constexpr uint8_t kWalMagic[4]   = { 'S', 'C', 'W', '1' };
constexpr uint8_t kMediaMagic[4] = { 'S', 'C', 'M', '1' };

void putBe32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

uint32_t getBe32(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void putBe64(uint8_t *p, uint64_t v) noexcept {
    putBe32(p, static_cast<uint32_t>(v >> 32));
    putBe32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

uint64_t getBe64(const uint8_t *p) noexcept {
    return (static_cast<uint64_t>(getBe32(p)) << 32) |
           static_cast<uint64_t>(getBe32(p + 4));
}

/* Howard Hinnant's civil-from-days algorithm (UTC days since 1970-01-01). */
int64_t daysFromCivil(int y, unsigned m, unsigned d) noexcept {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? -3 : 9)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool deriveWalKey(const uint8_t vault_key[kVaultKeyLen], uint8_t out_key[32]) noexcept {
    static constexpr uint8_t kSalt[] = "SilentChat/vault/wal/v1";
    static constexpr uint8_t kInfo[] = "wal-record-key";
    return hkdfSha256(vault_key, kVaultKeyLen,
                      kSalt, sizeof(kSalt) - 1,
                      kInfo, sizeof(kInfo) - 1,
                      out_key, 32);
}

bool deriveMediaKey(
    const uint8_t media_master_key[kMediaKeyLen],
    const std::string &blob_id,
    uint8_t out_key[32]) noexcept {
    static constexpr uint8_t kSalt[] = "SilentChat/vault/media/v1";
    std::string info = "media:" + blob_id;
    return hkdfSha256(media_master_key, kMediaKeyLen,
                      kSalt, sizeof(kSalt) - 1,
                      reinterpret_cast<const uint8_t *>(info.data()), info.size(),
                      out_key, 32);
}

} // namespace

void cleanse(void *ptr, size_t len) noexcept {
    if (ptr && len > 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

void cleanseString(std::string &s) noexcept {
    if (!s.empty()) {
        OPENSSL_cleanse(&s[0], s.size());
        s.clear();
    }
}

void cleanseVector(std::vector<uint8_t> &v) noexcept {
    if (!v.empty()) {
        OPENSSL_cleanse(v.data(), v.size());
        v.clear();
    }
}

bool randomBytes(uint8_t *out, size_t len) noexcept {
    if (!out || len == 0) return true;
    if (RAND_bytes(out, static_cast<int>(len)) != 1) {
        ERR_clear_error();
        return false;
    }
    return true;
}

std::string generateUuidV4() {
    uint8_t b[16]{};
    if (!randomBytes(b, sizeof(b))) {
        return "";
    }
    b[6] = static_cast<uint8_t>((b[6] & 0x0Fu) | 0x40u);
    b[8] = static_cast<uint8_t>((b[8] & 0x3Fu) | 0x80u);
    char buf[37];
    std::snprintf(
        buf, sizeof(buf),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3],
        b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return std::string(buf);
}

std::string base64Encode(const uint8_t *data, size_t len) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2u) / 3u) * 4u);
    size_t i = 0;
    while (i + 3u <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTab[(v >> 18) & 0x3Fu]);
        out.push_back(kTab[(v >> 12) & 0x3Fu]);
        out.push_back(kTab[(v >> 6) & 0x3Fu]);
        out.push_back(kTab[v & 0x3Fu]);
        i += 3u;
    }
    if (i < len) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1u < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        out.push_back(kTab[(v >> 18) & 0x3Fu]);
        out.push_back(kTab[(v >> 12) & 0x3Fu]);
        out.push_back(i + 1u < len ? kTab[(v >> 6) & 0x3Fu] : '=');
        out.push_back('=');
    }
    return out;
}

bool base64Decode(const std::string &in, std::vector<uint8_t> &out) {
    out.clear();
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };
    std::string clean;
    clean.reserve(in.size());
    for (unsigned char c : in) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        clean.push_back(static_cast<char>(c));
    }
    if (clean.empty()) return true;
    if (clean.size() % 4u != 0u) return false;

    out.reserve((clean.size() / 4u) * 3u);
    for (size_t i = 0; i < clean.size(); i += 4u) {
        int a = val(static_cast<unsigned char>(clean[i]));
        int b = val(static_cast<unsigned char>(clean[i + 1]));
        bool c_pad = (clean[i + 2] == '=');
        bool d_pad = (clean[i + 3] == '=');
        if (a < 0 || b < 0) return false;
        if (c_pad && !d_pad) return false;
        if ((c_pad || d_pad) && i + 4u != clean.size()) return false;

        int c = c_pad ? 0 : val(static_cast<unsigned char>(clean[i + 2]));
        int d = d_pad ? 0 : val(static_cast<unsigned char>(clean[i + 3]));
        if (c < 0 || d < 0) return false;

        uint32_t v = (static_cast<uint32_t>(a) << 18) |
                     (static_cast<uint32_t>(b) << 12) |
                     (static_cast<uint32_t>(c) << 6) |
                     static_cast<uint32_t>(d);
        out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        if (!c_pad) out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        if (!d_pad) out.push_back(static_cast<uint8_t>(v & 0xFFu));
    }
    return true;
}

bool sha256(const uint8_t *data, size_t len, uint8_t out[32]) noexcept {
    unsigned int md_len = 0;
    if (EVP_Digest(data, len, out, &md_len, EVP_sha256(), nullptr) != 1 || md_len != 32u) {
        ERR_clear_error();
        return false;
    }
    return true;
}

std::string sha256Base64(const uint8_t *data, size_t len) {
    uint8_t digest[32]{};
    if (!sha256(data, len, digest)) return "";
    return base64Encode(digest, sizeof(digest));
}

bool hkdfSha256(
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *salt, size_t salt_len,
    const uint8_t *info, size_t info_len,
    uint8_t *out, size_t out_len) noexcept {
    Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    if (!kdf) {
        ERR_clear_error();
        return false;
    }
    KdfCtx ctx(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
    if (!ctx) {
        ERR_clear_error();
        return false;
    }
    char digest_name[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t *>(ikm), ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t *>(salt), salt_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<uint8_t *>(info), info_len),
        OSSL_PARAM_construct_end()
    };
    if (EVP_KDF_derive(ctx.get(), out, out_len, params) != 1) {
        ERR_clear_error();
        return false;
    }
    return true;
}

bool deriveVaultKeyArgon2id(
    const std::string &passphrase,
    const uint8_t salt[kSaltLen],
    uint32_t mem_kib,
    uint32_t iterations,
    uint32_t lanes,
    uint8_t out_key[kVaultKeyLen]) noexcept {
    if (mem_kib < 64u || iterations < 1u || lanes < 1u) return false;
    Kdf kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
    if (!kdf) {
        ERR_clear_error();
        return false;
    }
    KdfCtx ctx(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
    if (!ctx) {
        ERR_clear_error();
        return false;
    }
    uint32_t threads = lanes;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_PASSWORD,
            const_cast<char *>(passphrase.data()), passphrase.size()),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT,
            const_cast<uint8_t *>(salt), kSaltLen),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem_kib),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_end()
    };
    if (EVP_KDF_derive(ctx.get(), out_key, kVaultKeyLen, params) != 1) {
        ERR_clear_error();
        return false;
    }
    return true;
}

bool aes256GcmEncrypt(
    const uint8_t key[32],
    const uint8_t iv[kIvLen],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    std::vector<uint8_t> &ct_out,
    uint8_t tag_out[kTagLen]) noexcept {
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return false;

    ct_out.resize(pt_len);
    int out_len = 0;
    int fin_len = 0;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvLen), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
        ERR_clear_error();
        return false;
    }
    if (aad && aad_len > 0) {
        int aad_out = 0;
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &aad_out, aad, static_cast<int>(aad_len)) != 1) {
            ERR_clear_error();
            return false;
        }
    }
    if (pt_len > 0) {
        if (EVP_EncryptUpdate(ctx.get(), ct_out.data(), &out_len, pt, static_cast<int>(pt_len)) != 1) {
            ERR_clear_error();
            return false;
        }
    }
    if (EVP_EncryptFinal_ex(ctx.get(), ct_out.data() + out_len, &fin_len) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagLen), tag_out) != 1) {
        ERR_clear_error();
        return false;
    }
    ct_out.resize(static_cast<size_t>(out_len + fin_len));
    return true;
}

bool aes256GcmDecrypt(
    const uint8_t key[32],
    const uint8_t iv[kIvLen],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[kTagLen],
    std::vector<uint8_t> &pt_out) noexcept {
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return false;

    pt_out.resize(ct_len);
    int out_len = 0;
    int fin_len = 0;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvLen), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
        ERR_clear_error();
        return false;
    }
    if (aad && aad_len > 0) {
        int aad_out = 0;
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &aad_out, aad, static_cast<int>(aad_len)) != 1) {
            ERR_clear_error();
            return false;
        }
    }
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), pt_out.data(), &out_len, ct, static_cast<int>(ct_len)) != 1) {
            cleanseVector(pt_out);
            ERR_clear_error();
            return false;
        }
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagLen),
                            const_cast<uint8_t *>(tag)) != 1 ||
        EVP_DecryptFinal_ex(ctx.get(), pt_out.data() + out_len, &fin_len) != 1) {
        cleanseVector(pt_out);
        ERR_clear_error();
        return false;
    }
    pt_out.resize(static_cast<size_t>(out_len + fin_len));
    return true;
}

sc_status sealVaultBlob(
    const VaultHeader &hdr,
    const uint8_t vault_key[kVaultKeyLen],
    const std::string &plaintext_json,
    std::vector<uint8_t> &out_blob) {
    uint8_t iv[kIvLen]{};
    if (!randomBytes(iv, sizeof(iv))) return SC_ERR_CRYPTO;

    uint8_t header[kVaultHeaderLen];
    std::memcpy(header, kVaultMagic, 4);
    header[4] = hdr.kdf_id;
    putBe32(header + 5, hdr.mem_kib);
    putBe32(header + 9, hdr.iterations);
    putBe32(header + 13, hdr.lanes);
    std::memcpy(header + 17, hdr.salt.data(), kSaltLen);
    std::memcpy(header + 33, iv, kIvLen);

    std::vector<uint8_t> ct;
    uint8_t tag[kTagLen]{};
    if (!aes256GcmEncrypt(
            vault_key, iv, header, sizeof(header),
            reinterpret_cast<const uint8_t *>(plaintext_json.data()), plaintext_json.size(),
            ct, tag)) {
        return SC_ERR_CRYPTO;
    }

    out_blob.clear();
    out_blob.reserve(sizeof(header) + ct.size() + sizeof(tag));
    out_blob.insert(out_blob.end(), header, header + sizeof(header));
    out_blob.insert(out_blob.end(), ct.begin(), ct.end());
    out_blob.insert(out_blob.end(), tag, tag + sizeof(tag));
    return SC_OK;
}

sc_status openVaultBlob(
    const uint8_t *blob, size_t blob_len,
    const std::string &passphrase,
    VaultHeader &out_hdr,
    uint8_t out_vault_key[kVaultKeyLen],
    std::string &out_plaintext_json) {
    if (!blob || blob_len < kVaultHeaderLen + kTagLen) return SC_ERR_CORRUPT_VAULT;
    if (std::memcmp(blob, kVaultMagic, 4) != 0) return SC_ERR_CORRUPT_VAULT;

    VaultHeader hdr;
    hdr.kdf_id = blob[4];
    hdr.mem_kib = getBe32(blob + 5);
    hdr.iterations = getBe32(blob + 9);
    hdr.lanes = getBe32(blob + 13);
    std::memcpy(hdr.salt.data(), blob + 17, kSaltLen);
    const uint8_t *iv = blob + 33;

    if (hdr.kdf_id != 1u) return SC_ERR_CORRUPT_VAULT;
    if (hdr.mem_kib < 64u || hdr.mem_kib > 1024u * 1024u ||
        hdr.iterations < 1u || hdr.iterations > 100u ||
        hdr.lanes < 1u || hdr.lanes > 16u) {
        return SC_ERR_CORRUPT_VAULT;
    }

    uint8_t derived[kVaultKeyLen]{};
    if (!deriveVaultKeyArgon2id(passphrase, hdr.salt.data(),
                                hdr.mem_kib, hdr.iterations, hdr.lanes, derived)) {
        cleanse(derived, sizeof(derived));
        return SC_ERR_CRYPTO;
    }

    const uint8_t *ct = blob + kVaultHeaderLen;
    size_t ct_len = blob_len - kVaultHeaderLen - kTagLen;
    const uint8_t *tag = blob + blob_len - kTagLen;

    std::vector<uint8_t> pt;
    if (!aes256GcmDecrypt(derived, iv, blob, kVaultHeaderLen, ct, ct_len, tag, pt)) {
        cleanse(derived, sizeof(derived));
        return SC_ERR_WRONG_PASSPHRASE;
    }

    out_hdr = hdr;
    std::memcpy(out_vault_key, derived, kVaultKeyLen);
    cleanse(derived, sizeof(derived));
    out_plaintext_json.assign(reinterpret_cast<const char *>(pt.data()), pt.size());
    cleanseVector(pt);
    return SC_OK;
}

sc_status sealWalBlob(
    const uint8_t vault_key[kVaultKeyLen],
    uint64_t seq,
    const std::string &delta_json,
    std::vector<uint8_t> &out_blob) {
    uint8_t wal_key[32]{};
    if (!deriveWalKey(vault_key, wal_key)) return SC_ERR_CRYPTO;

    uint8_t iv[kIvLen]{};
    if (!randomBytes(iv, sizeof(iv))) {
        cleanse(wal_key, sizeof(wal_key));
        return SC_ERR_CRYPTO;
    }

    uint8_t header[kWalHeaderLen];
    std::memcpy(header, kWalMagic, 4);
    putBe64(header + 4, seq);
    std::memcpy(header + 12, iv, kIvLen);

    std::vector<uint8_t> ct;
    uint8_t tag[kTagLen]{};
    bool ok = aes256GcmEncrypt(
        wal_key, iv, header, sizeof(header),
        reinterpret_cast<const uint8_t *>(delta_json.data()), delta_json.size(),
        ct, tag);
    cleanse(wal_key, sizeof(wal_key));
    if (!ok) return SC_ERR_CRYPTO;

    out_blob.clear();
    out_blob.reserve(sizeof(header) + ct.size() + sizeof(tag));
    out_blob.insert(out_blob.end(), header, header + sizeof(header));
    out_blob.insert(out_blob.end(), ct.begin(), ct.end());
    out_blob.insert(out_blob.end(), tag, tag + sizeof(tag));
    return SC_OK;
}

sc_status openWalBlob(
    const uint8_t vault_key[kVaultKeyLen],
    const uint8_t *blob, size_t blob_len,
    uint64_t &out_seq,
    std::string &out_delta_json) {
    if (!blob || blob_len < kWalHeaderLen + kTagLen) return SC_ERR_CORRUPT_VAULT;
    if (std::memcmp(blob, kWalMagic, 4) != 0) return SC_ERR_CORRUPT_VAULT;

    uint8_t wal_key[32]{};
    if (!deriveWalKey(vault_key, wal_key)) return SC_ERR_CRYPTO;

    uint64_t seq = getBe64(blob + 4);
    const uint8_t *iv = blob + 12;
    const uint8_t *ct = blob + kWalHeaderLen;
    size_t ct_len = blob_len - kWalHeaderLen - kTagLen;
    const uint8_t *tag = blob + blob_len - kTagLen;

    std::vector<uint8_t> pt;
    bool ok = aes256GcmDecrypt(wal_key, iv, blob, kWalHeaderLen, ct, ct_len, tag, pt);
    cleanse(wal_key, sizeof(wal_key));
    if (!ok) return SC_ERR_CORRUPT_VAULT;

    out_seq = seq;
    out_delta_json.assign(reinterpret_cast<const char *>(pt.data()), pt.size());
    cleanseVector(pt);
    return SC_OK;
}

sc_status sealMediaBlob(
    const uint8_t media_master_key[kMediaKeyLen],
    const std::string &blob_id,
    const uint8_t *data, size_t len,
    std::vector<uint8_t> &out_blob) {
    uint8_t media_key[32]{};
    if (!deriveMediaKey(media_master_key, blob_id, media_key)) return SC_ERR_CRYPTO;

    uint8_t iv[kIvLen]{};
    if (!randomBytes(iv, sizeof(iv))) {
        cleanse(media_key, sizeof(media_key));
        return SC_ERR_CRYPTO;
    }

    uint8_t header[kMediaHeaderLen];
    std::memcpy(header, kMediaMagic, 4);
    std::memcpy(header + 4, iv, kIvLen);

    std::vector<uint8_t> aad;
    aad.reserve(sizeof(header) + blob_id.size());
    aad.insert(aad.end(), header, header + sizeof(header));
    aad.insert(aad.end(), blob_id.begin(), blob_id.end());

    std::vector<uint8_t> ct;
    uint8_t tag[kTagLen]{};
    bool ok = aes256GcmEncrypt(media_key, iv, aad.data(), aad.size(), data, len, ct, tag);
    cleanse(media_key, sizeof(media_key));
    if (!ok) return SC_ERR_CRYPTO;

    out_blob.clear();
    out_blob.reserve(sizeof(header) + ct.size() + sizeof(tag));
    out_blob.insert(out_blob.end(), header, header + sizeof(header));
    out_blob.insert(out_blob.end(), ct.begin(), ct.end());
    out_blob.insert(out_blob.end(), tag, tag + sizeof(tag));
    return SC_OK;
}

sc_status openMediaBlob(
    const uint8_t media_master_key[kMediaKeyLen],
    const std::string &blob_id,
    const uint8_t *blob, size_t blob_len,
    std::vector<uint8_t> &out_data) {
    if (!blob || blob_len < kMediaHeaderLen + kTagLen) return SC_ERR_CORRUPT_VAULT;
    if (std::memcmp(blob, kMediaMagic, 4) != 0) return SC_ERR_CORRUPT_VAULT;

    uint8_t media_key[32]{};
    if (!deriveMediaKey(media_master_key, blob_id, media_key)) return SC_ERR_CRYPTO;

    const uint8_t *iv = blob + 4;
    std::vector<uint8_t> aad;
    aad.reserve(kMediaHeaderLen + blob_id.size());
    aad.insert(aad.end(), blob, blob + kMediaHeaderLen);
    aad.insert(aad.end(), blob_id.begin(), blob_id.end());

    const uint8_t *ct = blob + kMediaHeaderLen;
    size_t ct_len = blob_len - kMediaHeaderLen - kTagLen;
    const uint8_t *tag = blob + blob_len - kTagLen;

    bool ok = aes256GcmDecrypt(media_key, iv, aad.data(), aad.size(), ct, ct_len, tag, out_data);
    cleanse(media_key, sizeof(media_key));
    return ok ? SC_OK : SC_ERR_CORRUPT_VAULT;
}

int64_t parseIsoTimestampMs(const std::string &iso) {
    if (iso.size() < 19) return 0;
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    if (std::sscanf(iso.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &s) != 6) {
        return 0;
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 60) {
        return 0;
    }
    int64_t ms = 0;
    size_t pos = 19;
    if (pos < iso.size() && iso[pos] == '.') {
        ++pos;
        int scale = 100;
        while (pos < iso.size() && iso[pos] >= '0' && iso[pos] <= '9') {
            if (scale > 0) {
                ms += (iso[pos] - '0') * scale;
                scale /= 10;
            }
            ++pos;
        }
    }
    int64_t tz_offset_sec = 0;
    if (pos < iso.size() && (iso[pos] == '+' || iso[pos] == '-')) {
        int sign = (iso[pos] == '+') ? 1 : -1;
        int tzh = 0, tzm = 0;
        if (std::sscanf(iso.c_str() + pos + 1, "%2d:%2d", &tzh, &tzm) == 2 ||
            std::sscanf(iso.c_str() + pos + 1, "%2d%2d", &tzh, &tzm) == 2) {
            tz_offset_sec = sign * (tzh * 3600 + tzm * 60);
        }
    }
    int64_t days = daysFromCivil(y, static_cast<unsigned>(mo), static_cast<unsigned>(d));
    int64_t sec = days * 86400 + h * 3600 + mi * 60 + s - tz_offset_sec;
    return sec * 1000 + ms;
}

int64_t nowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

} // namespace sc
