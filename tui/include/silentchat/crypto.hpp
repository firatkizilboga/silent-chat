#pragma once

#include <silentchat/logger.hpp>
#include <silent.h>

#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace silentchat {

struct SilentIdentityDeleter {
    void operator()(silent_identity* id) const { silent_identity_free(id); }
};
using SilentIdentityPtr = std::unique_ptr<silent_identity, SilentIdentityDeleter>;

class Crypto {
public:
    static constexpr size_t kMaxIncomingPlaintext = 16u * 1024u * 1024u;
    static constexpr size_t kMaxIncomingBodyB64   = 24u * 1024u * 1024u;
    static constexpr size_t kMaxIncomingSigB64    = 32u * 1024u;
    static constexpr size_t kMaxIncomingPeerB64   = 8u * 1024u;

    Crypto() = default;
    ~Crypto() { clearSecret(); }

    bool hasIdentity() const { return identity_ != nullptr; }

    bool generateKeyPair(uint8_t suite = SILENT_SUITE_DEFAULT) {
        silent_suite_info info{};
        if (silent_get_suite_info(suite, &info) != SILENT_OK) return false;

        std::vector<uint8_t> sec(info.secret_len);
        size_t secLen = 0;
        if (silent_generate(suite, sec.data(), sec.size(), &secLen) != SILENT_OK ||
            secLen != info.secret_len) {
            OPENSSL_cleanse(sec.data(), sec.size());
            return false;
        }

        bool ok = installModernSecret(sec);
        OPENSSL_cleanse(sec.data(), sec.size());
        return ok;
    }

    bool validatePeerPublicKey(const std::string& peer) const {
        if (!peer.starts_with("sc2:") || peer.size() > kMaxIncomingPeerB64) return false;
        auto pub = base64Decode(peer.substr(4));
        return silent_public_validate(pub.data(), pub.size()) == SILENT_OK;
    }

    bool sealText(const std::string& peer, const std::string& text, std::string& body,
                  std::string& signature) const {
        if (!identity_ || !peer.starts_with("sc2:") || peer.size() > kMaxIncomingPeerB64) {
            return false;
        }
        if (text.size() > SILENT_MAX_PLAINTEXT || text.size() > static_cast<size_t>(INT_MAX)) {
            return false;
        }
        auto pub = base64Decode(peer.substr(4));
        if (silent_public_validate(pub.data(), pub.size()) != SILENT_OK) return false;

        std::vector<uint8_t> wire(suiteInfo_.overhead + text.size());
        size_t wireLen = 0;
        const uint8_t* msgPtr = text.empty()
            ? nullptr
            : reinterpret_cast<const uint8_t*>(text.data());
        if (silent_seal(identity_.get(), pub.data(), pub.size(), 1,
                        msgPtr, text.size(), wire.data(), wire.size(), &wireLen) != SILENT_OK ||
            wireLen != wire.size()) {
            return false;
        }

        auto sigOffset = static_cast<std::ptrdiff_t>(suiteInfo_.sig_len);
        signature = base64Encode(std::vector<uint8_t>(wire.begin(), wire.begin() + sigOffset));
        body = base64Encode(std::vector<uint8_t>(wire.begin() + sigOffset, wire.end()));
        return true;
    }

    std::optional<std::string> openText(const std::string& peer, const std::string& body,
                                        const std::string& signature) const {
        if (!identity_ || !peer.starts_with("sc2:")) return std::nullopt;
        if (peer.size() > kMaxIncomingPeerB64 ||
            signature.size() > kMaxIncomingSigB64 ||
            body.size() > kMaxIncomingBodyB64) {
            return std::nullopt;
        }

        auto pub = base64Decode(peer.substr(4));
        if (silent_public_validate(pub.data(), pub.size()) != SILENT_OK) return std::nullopt;

        silent_suite_info peerInfo{};
        if (silent_get_suite_info(pub[0], &peerInfo) != SILENT_OK) return std::nullopt;

        auto wire = base64Decode(signature);
        auto payload = base64Decode(body);
        const size_t bodyOverhead = peerInfo.overhead - peerInfo.sig_len;
        if (wire.size() != peerInfo.sig_len || payload.size() < bodyOverhead) {
            return std::nullopt;
        }
        const size_t ptLen = payload.size() - bodyOverhead;
        if (ptLen > kMaxIncomingPlaintext || ptLen > SILENT_MAX_PLAINTEXT) {
            return std::nullopt;
        }

        wire.reserve(wire.size() + payload.size());
        wire.insert(wire.end(), payload.begin(), payload.end());

        std::string text(ptLen, '\0');
        size_t outLen = 0;
        uint8_t* outPtr = ptLen > 0 ? reinterpret_cast<uint8_t*>(text.data()) : nullptr;
        if (silent_open(identity_.get(), pub.data(), pub.size(), 1,
                        wire.data(), wire.size(), outPtr, text.size(), &outLen) != SILENT_OK ||
            outLen != ptLen) {
            if (!text.empty()) OPENSSL_cleanse(text.data(), text.size());
            return std::nullopt;
        }
        return text;
    }

    std::string getPublicKey() const {
        if (!identity_ || bundle_.empty()) return "";
        return "sc2:" + base64Encode(bundle_);
    }

    std::string getPrivateKey() const {
        if (!identity_ || secret_.empty()) return "";
        return "sc2:" + base64Encode(secret_);
    }

    static std::string resolvePassphrase(const std::string& explicitPassphrase) {
        if (!explicitPassphrase.empty()) return explicitPassphrase;
        const char* env = std::getenv("SILENTCHAT_PASSPHRASE");
        return env ? std::string(env) : std::string();
    }

    static bool writeAllFd(int fd, const char* buf, size_t len) {
        size_t off = 0;
        while (off < len) {
            ssize_t n = write(fd, buf + off, len - off);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    static std::optional<std::string> readAllFd(const std::string& path, size_t maxBytes) {
        int fd = open(path.c_str(), O_RDONLY);
        if (fd < 0) return std::nullopt;
        std::string out;
        char chunk[4096];
        for (;;) {
            ssize_t n = read(fd, chunk, sizeof(chunk));
            if (n < 0) {
                OPENSSL_cleanse(chunk, sizeof(chunk));
                if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
                close(fd);
                return std::nullopt;
            }
            if (n == 0) break;
            if (out.size() + static_cast<size_t>(n) > maxBytes) {
                OPENSSL_cleanse(chunk, sizeof(chunk));
                if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
                close(fd);
                return std::nullopt;
            }
            out.append(chunk, static_cast<size_t>(n));
        }
        OPENSSL_cleanse(chunk, sizeof(chunk));
        close(fd);
        return out;
    }

    static std::optional<std::string> encryptSecretAtRest(const std::vector<uint8_t>& secret,
                                                          const std::string& passphrase) {
        if (secret.empty() || passphrase.empty()) return std::nullopt;
        constexpr int kIterations = 600000;
        uint8_t salt[16]{};
        uint8_t iv[12]{};
        uint8_t key[32]{};
        uint8_t tag[16]{};
        if (RAND_bytes(salt, sizeof(salt)) != 1 || RAND_bytes(iv, sizeof(iv)) != 1) {
            return std::nullopt;
        }
        if (PKCS5_PBKDF2_HMAC(passphrase.data(), static_cast<int>(passphrase.size()),
                              salt, sizeof(salt), kIterations, EVP_sha256(),
                              sizeof(key), key) != 1) {
            OPENSSL_cleanse(key, sizeof(key));
            return std::nullopt;
        }
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        std::vector<uint8_t> ct(secret.size());
        int len = 0, total = 0;
        bool ok = ctx &&
            EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1 &&
            EVP_EncryptUpdate(ctx, ct.data(), &len, secret.data(),
                              static_cast<int>(secret.size())) == 1;
        total = len;
        if (ok) {
            ok = EVP_EncryptFinal_ex(ctx, ct.data() + total, &len) == 1 &&
                 EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) == 1;
            total += len;
        }
        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(key, sizeof(key));
        if (!ok) return std::nullopt;

        std::vector<uint8_t> blob;
        blob.reserve(sizeof(salt) + sizeof(iv) + static_cast<size_t>(total) + sizeof(tag));
        blob.insert(blob.end(), salt, salt + sizeof(salt));
        blob.insert(blob.end(), iv, iv + sizeof(iv));
        blob.insert(blob.end(), ct.begin(), ct.begin() + total);
        blob.insert(blob.end(), tag, tag + sizeof(tag));
        return "sc2-enc:" + base64Encode(blob);
    }

    static std::optional<std::vector<uint8_t>> decryptSecretAtRest(const std::string& encoded,
                                                                   const std::string& passphrase) {
        if (passphrase.empty()) return std::nullopt;
        constexpr int kIterations = 600000;
        std::vector<uint8_t> blob = base64Decode(encoded);
        if (blob.size() <= 16u + 12u + 16u) return std::nullopt;
        const uint8_t* salt = blob.data();
        const uint8_t* iv = blob.data() + 16u;
        const size_t ctLen = blob.size() - 16u - 12u - 16u;
        const uint8_t* ct = blob.data() + 28u;
        uint8_t tag[16]{};
        std::memcpy(tag, blob.data() + 28u + ctLen, sizeof(tag));

        uint8_t key[32]{};
        if (PKCS5_PBKDF2_HMAC(passphrase.data(), static_cast<int>(passphrase.size()),
                              salt, 16, kIterations, EVP_sha256(),
                              sizeof(key), key) != 1) {
            OPENSSL_cleanse(key, sizeof(key));
            return std::nullopt;
        }
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        std::vector<uint8_t> pt(ctLen);
        int len = 0, total = 0;
        bool ok = ctx &&
            EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1 &&
            EVP_DecryptUpdate(ctx, pt.data(), &len, ct, static_cast<int>(ctLen)) == 1;
        total = len;
        if (ok) {
            ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, sizeof(tag), tag) == 1 &&
                 EVP_DecryptFinal_ex(ctx, pt.data() + total, &len) == 1;
            total += len;
        }
        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(key, sizeof(key));
        if (!ok) {
            if (!pt.empty()) OPENSSL_cleanse(pt.data(), pt.size());
            return std::nullopt;
        }
        pt.resize(static_cast<size_t>(total));
        return pt;
    }

    bool saveKeys(const std::string& privateKeyPath, const std::string& publicKeyPath,
                  const std::string& passphrase = "") {
        // Prepare both files in temp locations using direct POSIX write() (no stdio
        // buffering of secrets), then atomically publish privateKeyPath via link
        // (refusing to overwrite a concurrent client's key) and publicKeyPath via rename.
        std::string pass = resolvePassphrase(passphrase);
        struct PassGuard {
            std::string& s;
            ~PassGuard() { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
        } passGuard{pass};

        if (!identity_ || secret_.empty()) return false;
        std::string key;
        if (!pass.empty()) {
            auto enc = encryptSecretAtRest(secret_, pass);
            if (!enc) return false;
            key = std::move(*enc);
        } else {
            key = getPrivateKey();
        }
        struct KeyGuard {
            std::string& s;
            ~KeyGuard() { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
        } keyGuard{key};
        if (key.empty()) return false;

        std::string privTemp = privateKeyPath + ".XXXXXX";
        int privFd = mkstemp(privTemp.data());
        if (privFd < 0) return false;
        (void)fchmod(privFd, 0600);
        bool privWritten = writeAllFd(privFd, key.data(), key.size()) && (fsync(privFd) == 0);
        if (close(privFd) != 0) privWritten = false;
        if (!privWritten) {
            unlink(privTemp.c_str());
            return false;
        }

        std::string pubTemp = publicKeyPath + ".XXXXXX";
        int pubFd = mkstemp(pubTemp.data());
        if (pubFd < 0) {
            unlink(privTemp.c_str());
            return false;
        }
        (void)fchmod(pubFd, 0644);
        std::string pub = getPublicKey();
        bool pubWritten = writeAllFd(pubFd, pub.data(), pub.size());
        if (close(pubFd) != 0) pubWritten = false;
        if (!pubWritten) {
            unlink(pubTemp.c_str());
            unlink(privTemp.c_str());
            return false;
        }

        bool privPublished = (link(privTemp.c_str(), privateKeyPath.c_str()) == 0);
        unlink(privTemp.c_str());
        if (!privPublished) {
            unlink(pubTemp.c_str());
            return false;
        }

        if (rename(pubTemp.c_str(), publicKeyPath.c_str()) != 0) {
            unlink(pubTemp.c_str());
            unlink(privateKeyPath.c_str());
            return false;
        }
        // Raw seed bytes are no longer needed in RAM once identity_ is active and saved.
        dropRawSecret();
        return true;
    }

    bool loadKeys(const std::string& privateKeyPath, const std::string& publicKeyPath,
                  const std::string& passphrase = "") {
        auto privOpt = readAllFd(privateKeyPath, 64u * 1024u);
        if (!privOpt) return false;
        std::string privStr = std::move(*privOpt);
        struct StringCleanseGuard {
            std::string& s;
            ~StringCleanseGuard() {
                if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
            }
        } privGuard{privStr};

        auto pubOpt = readAllFd(publicKeyPath, 64u * 1024u);
        bool hasPub = pubOpt.has_value();
        std::string pubStr = hasPub ? std::move(*pubOpt) : std::string();

        clearSecret();
        if (privStr.starts_with("sc2-enc:")) {
            std::string pass = resolvePassphrase(passphrase);
            struct PassGuard {
                std::string& s;
                ~PassGuard() { if (!s.empty()) OPENSSL_cleanse(s.data(), s.size()); }
            } passGuard{pass};
            std::string encoded = privStr.substr(8);
            while (!encoded.empty() &&
                   (encoded.back() == '\n' || encoded.back() == '\r')) {
                encoded.pop_back();
            }
            auto ptOpt = decryptSecretAtRest(encoded, pass);
            if (!ptOpt) return false;
            std::vector<uint8_t> bytes = std::move(*ptOpt);
            struct VecCleanseGuard {
                std::vector<uint8_t>& v;
                ~VecCleanseGuard() {
                    if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
                }
            } bytesGuard{bytes};
            if (!installModernSecret(bytes, /*retainRawSecret=*/false)) return false;
            if (hasPub && pubStr != getPublicKey()) {
                clearSecret();
                return false;
            }
            return true;
        }
        if (privStr.starts_with("sc2:")) {
            std::string encoded = privStr.substr(4);
            struct EncCleanseGuard {
                std::string& s;
                ~EncCleanseGuard() {
                    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
                }
            } encGuard{encoded};
            while (!encoded.empty() &&
                   (encoded.back() == '\n' || encoded.back() == '\r')) {
                encoded.pop_back();
            }
            std::vector<uint8_t> bytes = base64Decode(encoded);
            struct VecCleanseGuard {
                std::vector<uint8_t>& v;
                ~VecCleanseGuard() {
                    if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
                }
            } bytesGuard{bytes};

            if (!installModernSecret(bytes, /*retainRawSecret=*/false)) return false;
            if (hasPub && pubStr != getPublicKey()) {
                clearSecret();
                return false;
            }
            return true;
        }
        return false;
    }

    std::string signChallenge(const std::string& nonce,
                              const std::string& alias,
                              bool isRegister) const {
        if (!identity_) return "";
        std::vector<uint8_t> sig(suiteInfo_.sig_len);
        size_t sigLen = 0;
        const uint8_t purpose = isRegister
            ? static_cast<uint8_t>(SILENT_AUTH_REGISTER)
            : static_cast<uint8_t>(SILENT_AUTH_LOGIN);
        if (silent_auth_sign(identity_.get(), purpose,
                             reinterpret_cast<const uint8_t*>(alias.data()), alias.size(),
                             reinterpret_cast<const uint8_t*>(nonce.data()), nonce.size(),
                             sig.data(), sig.size(), &sigLen) != SILENT_OK ||
            sigLen != suiteInfo_.sig_len) {
            return "";
        }
        return base64Encode(sig);
    }

    static std::string base64Encode(const std::vector<uint8_t>& data) {
        if (data.empty()) return "";
        BIO* b64 = BIO_new(BIO_f_base64());
        BIO* mem = BIO_new(BIO_s_mem());
        if (!b64 || !mem) {
            if (b64) BIO_free(b64);
            if (mem) BIO_free(mem);
            return "";
        }
        BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
        BIO_push(b64, mem);
        BIO_write(b64, data.data(), static_cast<int>(data.size()));
        BIO_flush(b64);
        char* outData = nullptr;
        long outLen = BIO_get_mem_data(mem, &outData);
        std::string result(outData, outLen > 0 ? static_cast<size_t>(outLen) : 0u);
        if (outData && outLen > 0) OPENSSL_cleanse(outData, static_cast<size_t>(outLen));
        BIO_free_all(b64);
        return result;
    }

    static std::string base64Encode(const std::string& data) {
        return base64Encode(std::vector<uint8_t>(data.begin(), data.end()));
    }

    static std::vector<uint8_t> base64Decode(const std::string& encoded) {
        if (encoded.empty()) return {};
        BIO* b64 = BIO_new(BIO_f_base64());
        BIO* mem = BIO_new_mem_buf(encoded.c_str(), static_cast<int>(encoded.size()));
        if (!b64 || !mem) {
            if (b64) BIO_free(b64);
            if (mem) BIO_free(mem);
            return {};
        }
        BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
        BIO_push(b64, mem);
        std::vector<uint8_t> result(encoded.size());
        int len = BIO_read(b64, result.data(), static_cast<int>(result.size()));
        BIO_free_all(b64);
        if (len > 0) result.resize(static_cast<size_t>(len));
        else result.clear();
        return result;
    }

private:
    void dropRawSecret() {
        if (!secret_.empty()) {
            OPENSSL_cleanse(secret_.data(), secret_.size());
            secret_.clear();
        }
    }

    void clearSecret() {
        identity_.reset();
        dropRawSecret();
        bundle_.clear();
        suiteInfo_ = silent_suite_info{};
    }

    bool installModernSecret(const std::vector<uint8_t>& sec, bool retainRawSecret = true) {
        if (sec.empty()) return false;
        silent_identity* rawId = nullptr;
        if (silent_identity_create(sec.data(), sec.size(), &rawId) != SILENT_OK || !rawId) {
            return false;
        }
        SilentIdentityPtr newId(rawId);

        silent_suite_info info{};
        if (silent_get_suite_info(silent_identity_suite(newId.get()), &info) != SILENT_OK) {
            return false;
        }

        std::vector<uint8_t> pub(info.public_len);
        size_t pubLen = 0;
        if (silent_identity_public(newId.get(), pub.data(), pub.size(), &pubLen) != SILENT_OK ||
            pubLen != info.public_len) {
            return false;
        }

        clearSecret();
        identity_ = std::move(newId);
        if (retainRawSecret) {
            secret_ = sec;
        }
        bundle_ = std::move(pub);
        suiteInfo_ = info;
        return true;
    }

    SilentIdentityPtr identity_;
    silent_suite_info suiteInfo_{};
    std::vector<uint8_t> secret_;
    std::vector<uint8_t> bundle_;
};

} // namespace silentchat
