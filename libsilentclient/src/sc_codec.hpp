#ifndef SC_CODEC_HPP
#define SC_CODEC_HPP

#include "silent_client.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sc {

constexpr size_t kVaultKeyLen   = 32u;
constexpr size_t kMediaKeyLen   = 32u;
constexpr size_t kSaltLen       = 16u;
constexpr size_t kIvLen         = 12u;
constexpr size_t kTagLen        = 16u;

/* Binary headers:
 * SCV1: [magic(4) | kdf_id(1) | mem_kib(4) | iters(4) | lanes(4) | salt(16) | iv(12)] = 45B + ct + tag(16)
 * SCW1: [magic(4) | seq(8) | iv(12)] = 24B + ct + tag(16)
 * SCM1: [magic(4) | iv(12)] = 16B + ct + tag(16)   (AAD = magic || iv || blob_id)
 */
constexpr size_t kVaultHeaderLen = 4u + 1u + 12u + kSaltLen + kIvLen;
constexpr size_t kWalHeaderLen   = 4u + 8u + kIvLen;
constexpr size_t kMediaHeaderLen = 4u + kIvLen;

struct VaultHeader {
    uint8_t kdf_id = 1; /* 1 = Argon2id */
    uint32_t mem_kib = SC_DEFAULT_ARGON2_MEM_KIB;
    uint32_t iterations = SC_DEFAULT_ARGON2_ITERS;
    uint32_t lanes = SC_DEFAULT_ARGON2_LANES;
    std::array<uint8_t, kSaltLen> salt{};
};

/* Cleanse sensitive buffers safely. */
void cleanse(void *ptr, size_t len) noexcept;
void cleanseString(std::string &s) noexcept;
void cleanseVector(std::vector<uint8_t> &v) noexcept;

/* CSPRNG & UUIDv4 */
bool randomBytes(uint8_t *out, size_t len) noexcept;
std::string generateUuidV4();

/* Standard RFC 4648 Base64 */
std::string base64Encode(const uint8_t *data, size_t len);
bool base64Decode(const std::string &in, std::vector<uint8_t> &out);

/* SHA-256 & HKDF-SHA256 */
bool sha256(const uint8_t *data, size_t len, uint8_t out[32]) noexcept;
std::string sha256Base64(const uint8_t *data, size_t len);
bool hkdfSha256(
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *salt, size_t salt_len,
    const uint8_t *info, size_t info_len,
    uint8_t *out, size_t out_len) noexcept;

/* Argon2id KDF (OpenSSL 3.5) */
bool deriveVaultKeyArgon2id(
    const std::string &passphrase,
    const uint8_t salt[kSaltLen],
    uint32_t mem_kib,
    uint32_t iterations,
    uint32_t lanes,
    uint8_t out_key[kVaultKeyLen]) noexcept;

/* AES-256-GCM */
bool aes256GcmEncrypt(
    const uint8_t key[32],
    const uint8_t iv[kIvLen],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    std::vector<uint8_t> &ct_out,
    uint8_t tag_out[kTagLen]) noexcept;

bool aes256GcmDecrypt(
    const uint8_t key[32],
    const uint8_t iv[kIvLen],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[kTagLen],
    std::vector<uint8_t> &pt_out) noexcept;

/* SCV1 Vault seal/open */
sc_status sealVaultBlob(
    const VaultHeader &hdr,
    const uint8_t vault_key[kVaultKeyLen],
    const std::string &plaintext_json,
    std::vector<uint8_t> &out_blob);

sc_status openVaultBlob(
    const uint8_t *blob, size_t blob_len,
    const std::string &passphrase,
    VaultHeader &out_hdr,
    uint8_t out_vault_key[kVaultKeyLen],
    std::string &out_plaintext_json);

/* SCW1 Encrypted WAL delta seal/open */
sc_status sealWalBlob(
    const uint8_t vault_key[kVaultKeyLen],
    uint64_t seq,
    const std::string &delta_json,
    std::vector<uint8_t> &out_blob);

sc_status openWalBlob(
    const uint8_t vault_key[kVaultKeyLen],
    const uint8_t *blob, size_t blob_len,
    uint64_t &out_seq,
    std::string &out_delta_json);

/* SCM1 Encrypted media blob seal/open */
sc_status sealMediaBlob(
    const uint8_t media_master_key[kMediaKeyLen],
    const std::string &blob_id,
    const uint8_t *data, size_t len,
    std::vector<uint8_t> &out_blob);

sc_status openMediaBlob(
    const uint8_t media_master_key[kMediaKeyLen],
    const std::string &blob_id,
    const uint8_t *blob, size_t blob_len,
    std::vector<uint8_t> &out_data);

/* ISO-8601 UTC timestamp parser (milliseconds since epoch, 0 on parse failure). */
int64_t parseIsoTimestampMs(const std::string &iso);
int64_t nowMs();

} // namespace sc

#endif // SC_CODEC_HPP
