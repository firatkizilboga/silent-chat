#pragma once

#include <silentchat/config.hpp>
#include <silentchat/logger.hpp>
#include <silentchat/crypto.hpp>
#include <silentchat/http.hpp>
#include <silentchat/database.hpp>
#include <silentchat/app_db.hpp>

#include <string>
#include <map>
#include <vector>
#include <memory>
#include <set>
#include <functional>
#include <atomic>
#include <thread>
#include <condition_variable>
#include <fstream>
#include <sstream>
#include <chrono>
#include <filesystem>

namespace silentchat {

class Backend {
public:
    explicit Backend(const std::string& serverUrl = SERVER_URL) {
        http_.setBaseUrl(serverUrl);
        appDB_ = std::make_unique<AppDB>();
        if (!appDB_->init()) {
            LOG_ERROR("Backend", "Failed to initialize AppDB");
        }
    }

    ~Backend() {
        stopPolling();
        cleanseSessionSecrets();
    }

    bool registerAndLogin(const std::string& alias) {
        namespace fs = std::filesystem;
        LOG_INFO("Backend", "Starting registerAndLogin for alias: " + alias);
        if (alias.empty() || alias == "." || alias == ".." || alias.size() > 64 ||
            alias.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._:-") != std::string::npos) return false;
        peerPublicKeys_.clear();
        cleanseSessionSecrets();
        alias_ = alias;

        fs::path userDir = getUserDir(alias_);
        createPrivateDir(userDir);
        LOG_DEBUG("Backend", "User directory: " + userDir.string());

        fs::path dbPath = userDir / "chat.db";
        db_ = std::make_unique<Database>(dbPath.string());
        LOG_DEBUG("Backend", "Database initialized");

        bool hasKeys = loadState();
        LOG_INFO("Backend", hasKeys ? "Existing keys loaded" : "No existing keys found");

        if (!hasKeys && fs::exists(userDir / "private_key.pem")) return false;
        if (!hasKeys) {
            LOG_INFO("Backend", "Generating new key pair...");
            if (!crypto_.generateKeyPair()) {
                LOG_ERROR("Backend", "Failed to generate key pair");
                return false;
            }
            LOG_INFO("Backend", "Key pair generated successfully");

            LOG_INFO("Backend", "Requesting registration challenge...");
            auto regChallenge = http_.post("/auth/register-challenge", {{"alias", alias}});
            if (!regChallenge.success()) {
                LOG_ERROR("Backend", "Registration challenge failed: " + std::to_string(regChallenge.statusCode));
                return false;
            }

            json regChallengeJson = json::parse(regChallenge.body);
            std::string nonce = regChallengeJson["nonce"];
            // Persist the seed before the server can accept the new identity.
            if (!crypto_.saveKeys((userDir / "private_key.pem").string(),
                                  (userDir / "public_key.pem").string())) return false;
            std::string signedNonce = crypto_.signChallenge(nonce, alias, true);

            auto regComplete = http_.post("/auth/register-complete", {
                {"alias", alias},
                {"publicKey", crypto_.getPublicKey()},
                {"nonce", nonce},
                {"signedNonce", signedNonce}
            });

            if (regComplete.statusCode != 201 && regComplete.statusCode != 409) {
                LOG_ERROR("Backend", "Registration failed: " + std::to_string(regComplete.statusCode) + " " + regComplete.body);
                return false;
            }
            LOG_INFO("Backend", "Registration complete (status: " + std::to_string(regComplete.statusCode) + ")");
        }

        LOG_INFO("Backend", "Requesting login challenge...");
        auto loginChallenge = http_.post("/auth/login-challenge", {{"alias", alias}});

        if (loginChallenge.statusCode == 404 && hasKeys) {
            LOG_WARN("Backend", "User not found on server, re-registering with existing keys...");
            auto regChallenge = http_.post("/auth/register-challenge", {{"alias", alias}});
            if (!regChallenge.success()) return false;

            json regChallengeJson = json::parse(regChallenge.body);
            std::string nonce = regChallengeJson["nonce"];
            std::string signedNonce = crypto_.signChallenge(nonce, alias, true);

            auto regComplete = http_.post("/auth/register-complete", {
                {"alias", alias},
                {"publicKey", crypto_.getPublicKey()},
                {"nonce", nonce},
                {"signedNonce", signedNonce}
            });

            if (regComplete.statusCode != 201 && regComplete.statusCode != 409) return false;

            loginChallenge = http_.post("/auth/login-challenge", {{"alias", alias}});
        }

        if (!loginChallenge.success()) {
            LOG_ERROR("Backend", "Login challenge failed: " + std::to_string(loginChallenge.statusCode) + " " + loginChallenge.body);
            return false;
        }

        json loginChallengeJson = json::parse(loginChallenge.body);
        std::string challenge = loginChallengeJson.contains("challenge")
            ? loginChallengeJson["challenge"].get<std::string>()
            : loginChallengeJson["nonce"].get<std::string>();

        std::string signedChallenge = crypto_.signChallenge(challenge, alias, false);

        auto loginComplete = http_.post("/auth/login-complete", {
            {"alias", alias},
            {"nonce", challenge},
            {"signedChallenge", signedChallenge}
        });

        if (!loginComplete.success()) {
            LOG_ERROR("Backend", "Login failed: " + std::to_string(loginComplete.statusCode) + " " + loginComplete.body);
            return false;
        }
        LOG_INFO("Backend", "Login successful!");

        json loginCompleteJson = json::parse(loginComplete.body);
        jwt_ = loginCompleteJson["token"];
        http_.setBearerToken(jwt_);

        saveState();

        if (appDB_) appDB_->updateUserLogin(alias);

        return true;
    }

    bool isLoggedIn() const { return !jwt_.empty(); }
    const std::string& getAlias() const { return alias_; }

    bool sendMessage(const std::string& target, const std::string& text) {
        std::lock_guard lock(sessionMutex_);
        if (!crypto_.hasIdentity()) return false;
        if (!peerPublicKeys_.contains(target) && !fetchPeerKey(target)) return false;
        std::string encryptedMsg, signature;
        if (!crypto_.sealText(peerPublicKeys_[target], text, encryptedMsg, signature)) return false;

        auto now = std::chrono::duration<double>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
        auto response = http_.post("/messages", {
            {"recipientAlias", target},
            {"type", "TEXT"},
            {"encryptedMessage", encryptedMsg},
            {"signature", signature}
        });

        if (!response.success()) return false;
        db_->addMessage(signature, target, "Me", text, now, 0);
        return true;
    }

    std::vector<Message> getMessages(const std::string& peer) {
        return db_->getMessages(peer);
    }

    std::vector<std::string> getPeers() {
        return db_->getPeers();
    }

    using UpdateCallback = std::function<void(const std::set<std::string>&)>;

    void startPolling(UpdateCallback callback) {
        if (polling_) return;
        updateCallback_ = callback;
        polling_ = true;
        pollThread_ = std::thread([this]() {
            while (polling_) {
                try {
                    int64_t lastId = db_->getLastMessageId();
                    std::string endpoint = "/messages?since=" + std::to_string(lastId);
                    auto response = http_.get(endpoint);
                    if (response.success() && !response.body.empty()) {
                        json messages = json::parse(response.body);
                        if (messages.is_array() && !messages.empty()) {
                            auto updatedPeers = decryptIncoming(messages);
                            if (!updatedPeers.empty() && updateCallback_)
                                updateCallback_(updatedPeers);
                        }
                    }
                } catch (...) {}

                std::unique_lock<std::mutex> lock(pollMutex_);
                pollCV_.wait_for(lock, std::chrono::seconds(1), [this]() {
                    return !polling_.load();
                });
            }
        });
    }

    void stopPolling() {
        polling_ = false;
        pollCV_.notify_all();
        if (pollThread_.joinable()) pollThread_.join();
    }

    AppDB* getAppDB() { return appDB_.get(); }

private:
    bool loadState() {
        namespace fs = std::filesystem;
        fs::path userDir = getUserDir(alias_);
        fs::path privateKeyPath = userDir / "private_key.pem";
        fs::path publicKeyPath  = userDir / "public_key.pem";
        fs::path tokenPath      = userDir / "token.txt";
        fs::path dbPath         = userDir / "chat.db";

        if (!fs::exists(privateKeyPath)) return false;
        if (!crypto_.loadKeys(privateKeyPath.string(), publicKeyPath.string())) return false;

        if (fs::exists(tokenPath)) {
            std::ifstream tokenFile(tokenPath);
            std::getline(tokenFile, jwt_);
        }

        db_ = std::make_unique<Database>(dbPath.string());
        return true;
    }

    void cleanseSessionSecrets() {
        if (!jwt_.empty()) {
            OPENSSL_cleanse(jwt_.data(), jwt_.size());
            jwt_.clear();
        }
    }

    static void createPrivateDir(const std::filesystem::path& dir) {
        namespace fs = std::filesystem;
        if (dir.empty()) return;
        std::error_code ec;
        if (dir.has_parent_path() && !fs::exists(dir.parent_path(), ec)) {
            createPrivateDir(dir.parent_path());
        }
        if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
            fs::create_directories(dir, ec);
        }
        (void)chmod(dir.c_str(), 0700);
    }

    void saveState() {
        namespace fs = std::filesystem;
        fs::path userDir = getUserDir(alias_);
        createPrivateDir(userDir);
        if (!jwt_.empty()) {
            std::string tokenPath = (userDir / "token.txt").string();
            std::string tmpPath = tokenPath + ".XXXXXX";
            int fd = mkstemp(tmpPath.data());
            if (fd >= 0) {
                (void)fchmod(fd, 0600);
                bool ok = Crypto::writeAllFd(fd, jwt_.data(), jwt_.size());
                if (close(fd) != 0) ok = false;
                if (!ok || rename(tmpPath.c_str(), tokenPath.c_str()) != 0) {
                    unlink(tmpPath.c_str());
                }
            }
        }
    }

    bool fetchPeerKey(const std::string& target) {
        if (!crypto_.hasIdentity()) return false;
        auto response = http_.get("/keys/" + target);
        if (!response.success()) return false;
        json responseJson = json::parse(response.body);
        if (!responseJson.contains("publicKey") || !responseJson["publicKey"].is_string()) return false;
        std::string key = responseJson["publicKey"].get<std::string>();
        if (!key.starts_with("sc2:") || !crypto_.validatePeerPublicKey(key)) return false;
        if (!db_->pinPeerKey(target, key)) return false;
        peerPublicKeys_[target] = std::move(key);
        return true;
    }

    std::set<std::string> decryptIncoming(const json& messages) {
        std::lock_guard lock(sessionMutex_);
        std::set<std::string> newChats;
        int64_t maxId = db_->getLastMessageId();

        for (const auto& m : messages) {
            if (!m.is_object() ||
                !m.contains("signature") || !m["signature"].is_string() ||
                !m.contains("encryptedMessage") || !m["encryptedMessage"].is_string() ||
                !m.contains("type") || !m["type"].is_string()) {
                continue;
            }
            std::string sender           = m.value("senderAlias", "Unknown");
            std::string signature        = m["signature"].get<std::string>();
            std::string encryptedMessage = m["encryptedMessage"].get<std::string>();
            std::string type             = m["type"].get<std::string>();
            int64_t msgId                = m.value("id", int64_t(0));

            if (sender == alias_) {
                if (msgId > maxId) maxId = msgId;
                continue;
            }

            if (peerPublicKeys_.find(sender) == peerPublicKeys_.end()) {
                if (!fetchPeerKey(sender)) {
                    // Abort batch on transient key-fetch failure so we do not
                    // advance the watermark past an unprocessed message.
                    break;
                }
            }

            if (msgId > maxId) maxId = msgId;

            if (!crypto_.hasIdentity() || type != "TEXT") continue;
            auto text = crypto_.openText(peerPublicKeys_[sender], encryptedMessage, signature);
            if (text) {
                double timestamp = m.value("timestamp",
                    std::chrono::duration<double>(
                        std::chrono::system_clock::now().time_since_epoch()
                    ).count());
                if (db_->addMessage(signature, sender, sender, *text, timestamp, msgId))
                    newChats.insert(sender);
            }
        }

        if (maxId > db_->getLastMessageId()) db_->setLastMessageId(maxId);
        return newChats;
    }

    std::string alias_;
    std::string jwt_;
    Crypto crypto_;
    HttpClient http_;
    std::unique_ptr<Database> db_;
    std::unique_ptr<AppDB> appDB_;

    std::mutex sessionMutex_;
    std::map<std::string, std::string> peerPublicKeys_;

    std::atomic<bool> polling_{false};
    std::thread pollThread_;
    UpdateCallback updateCallback_;
    std::mutex pollMutex_;
    std::condition_variable pollCV_;
};

} // namespace silentchat
