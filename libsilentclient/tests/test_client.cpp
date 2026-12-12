#include "silent_client.h"
#include "silent.h"
#include "../src/sc_json.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using sc::Json;

namespace {

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

const sc_kdf_params kFastKdf{ 256u, 1u, 1u }; /* Fast Argon2id params for unit tests */

struct MockRelay {
    struct StoredMsg {
        int64_t id = 0;
        std::string sender;
        std::string recipient;
        std::string type;
        std::string encrypted_message;
        std::string signature;
        std::string server_timestamp;
        std::string client_msg_id;
    };

    std::map<std::string, std::string> users; /* alias -> sc2:pub */
    std::map<std::string, std::string> reg_nonces;
    std::map<std::string, std::string> login_nonces;
    std::map<std::string, std::string> tokens; /* token -> alias */
    std::vector<StoredMsg> messages;
    std::map<std::string, std::string> files; /* fileId -> encryptedContent */
    int64_t next_msg_id = 1;
    int64_t next_ts_sec = static_cast<int64_t>(std::time(nullptr)) + 1;
    int token_counter = 1;
    int file_counter = 1;

    /* Fault-injection hooks */
    bool fail_next_send_after_commit = false;
    bool fail_next_auth_401 = false;
    bool fail_next_file_503 = false;

    std::string nextIso() {
        std::time_t s = static_cast<std::time_t>(next_ts_sec++);
        struct tm g{};
        gmtime_r(&s, &g);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.000000+00:00",
                      g.tm_year + 1900, g.tm_mon + 1, g.tm_mday,
                      g.tm_hour, g.tm_min, g.tm_sec);
        return std::string(buf);
    }

    static bool b64Decode(const std::string &in, std::vector<uint8_t> &out) {
        out.clear();
        auto val = [](unsigned char c) -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+' || c == '-') return 62;
            if (c == '/' || c == '_') return 63;
            return -1;
        };
        if (in.size() % 4 != 0) return false;
        for (size_t i = 0; i < in.size(); i += 4) {
            int a = val(static_cast<unsigned char>(in[i]));
            int b = val(static_cast<unsigned char>(in[i + 1]));
            bool cp = in[i + 2] == '=';
            bool dp = in[i + 3] == '=';
            int c = cp ? 0 : val(static_cast<unsigned char>(in[i + 2]));
            int d = dp ? 0 : val(static_cast<unsigned char>(in[i + 3]));
            if (a < 0 || b < 0 || c < 0 || d < 0) return false;
            uint32_t v = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) |
                         (static_cast<uint32_t>(c) << 6) | static_cast<uint32_t>(d);
            out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
            if (!cp) out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            if (!dp) out.push_back(static_cast<uint8_t>(v & 0xFFu));
        }
        return true;
    }

    static bool verifyAuthSig(const std::string &pub_sc2, uint8_t purpose,
                              const std::string &alias, const std::string &nonce,
                              const std::string &sig_b64) {
        if (pub_sc2.compare(0, 4, "sc2:") != 0) return false;
        std::vector<uint8_t> pub, sig;
        if (!b64Decode(pub_sc2.substr(4), pub)) return false;
        if (!b64Decode(sig_b64, sig)) return false;
        return silent_auth_verify(
            pub.data(), pub.size(), purpose,
            reinterpret_cast<const uint8_t *>(alias.data()), alias.size(),
            reinterpret_cast<const uint8_t *>(nonce.data()), nonce.size(),
            sig.data(), sig.size()) == SILENT_OK;
    }

    std::pair<int, std::string> handle(const sc_http_request &req) {
        std::string method = req.method ? req.method : "";
        std::string path = req.path ? req.path : "";
        std::string body = (req.body && req.body_len > 0) ? std::string(req.body, req.body_len) : "";
        std::string tok = req.auth_token ? req.auth_token : "";

        if (method == "POST" && path == "/auth/register-challenge") {
            Json j; CHECK(Json::parse(body, j));
            std::string alias = j["alias"].asString();
            if (users.count(alias)) return { 409, "{\"detail\":\"Alias already taken\"}" };
            std::string nonce = "reg-nonce-" + std::to_string(token_counter++);
            reg_nonces[nonce] = alias;
            Json r = Json::object(); r["nonce"] = nonce;
            return { 200, r.dump() };
        }
        if (method == "POST" && path == "/auth/register-complete") {
            Json j; CHECK(Json::parse(body, j));
            std::string alias = j["alias"].asString();
            std::string nonce = j["nonce"].asString();
            std::string pub = j["publicKey"].asString();
            std::string sig = j["signedNonce"].asString();
            if (!reg_nonces.count(nonce) || reg_nonces[nonce] != alias) return { 404, "{\"detail\":\"Bad nonce\"}" };
            if (!verifyAuthSig(pub, SILENT_AUTH_REGISTER, alias, nonce, sig)) return { 401, "{\"detail\":\"Bad sig\"}" };
            reg_nonces.erase(nonce);
            users[alias] = pub;
            return { 201, "{\"message\":\"User registered successfully\"}" };
        }
        if (method == "POST" && path == "/auth/login-challenge") {
            Json j; CHECK(Json::parse(body, j));
            std::string alias = j["alias"].asString();
            if (!users.count(alias)) return { 404, "{\"detail\":\"User not found\"}" };
            std::string nonce = "login-nonce-" + std::to_string(token_counter++);
            login_nonces[nonce] = alias;
            Json r = Json::object(); r["nonce"] = nonce;
            return { 200, r.dump() };
        }
        if (method == "POST" && path == "/auth/login-complete") {
            Json j; CHECK(Json::parse(body, j));
            std::string alias = j["alias"].asString();
            std::string nonce = j["nonce"].asString();
            std::string sig = j["signedChallenge"].asString();
            if (!login_nonces.count(nonce) || login_nonces[nonce] != alias) return { 404, "{\"detail\":\"Bad nonce\"}" };
            if (!verifyAuthSig(users[alias], SILENT_AUTH_LOGIN, alias, nonce, sig)) return { 401, "{\"detail\":\"Bad sig\"}" };
            login_nonces.erase(nonce);
            std::string jwt = "jwt-" + alias + "-" + std::to_string(token_counter++);
            tokens[jwt] = alias;
            Json r = Json::object(); r["token"] = jwt;
            return { 200, r.dump() };
        }

        /* Authenticated routes */
        if (fail_next_auth_401) {
            fail_next_auth_401 = false;
            return { 401, "{\"detail\":\"Token expired\"}" };
        }
        auto tit = tokens.find(tok);
        if (tit == tokens.end()) return { 401, "{\"detail\":\"Unauthorized\"}" };
        std::string current_user = tit->second;

        if (method == "GET" && path.compare(0, 6, "/keys/") == 0) {
            std::string target = path.substr(6);
            auto uit = users.find(target);
            if (uit == users.end()) return { 404, "{\"detail\":\"User not found\"}" };
            Json r = Json::object();
            r["alias"] = target;
            r["publicKey"] = uit->second;
            return { 200, r.dump() };
        }
        if (method == "POST" && path == "/messages") {
            Json j; CHECK(Json::parse(body, j));
            std::string recip = j["recipientAlias"].asString();
            std::string type = j["type"].asString();
            std::string enc = j["encryptedMessage"].asString();
            std::string sig = j["signature"].asString();
            std::string cid = j.get("clientMsgId") ? j["clientMsgId"].asString() : "";
            if (!users.count(recip)) return { 404, "{\"detail\":\"Recipient not found\"}" };

            /* Idempotency check on (sender, recipient, type, clientMsgId) */
            if (!cid.empty()) {
                for (const auto &m : messages) {
                    if (m.sender == current_user && m.recipient == recip &&
                        m.type == type && m.client_msg_id == cid) {
                        Json r = Json::object();
                        r["message"] = "Message accepted";
                        r["id"] = m.id;
                        r["serverTimestamp"] = m.server_timestamp;
                        return { 202, r.dump() };
                    }
                }
            }

            StoredMsg sm;
            sm.id = next_msg_id++;
            sm.sender = current_user;
            sm.recipient = recip;
            sm.type = type;
            sm.signature = sig;
            sm.server_timestamp = nextIso();
            sm.client_msg_id = cid;
            if (type == "FILE") {
                std::string fid = "file-" + std::to_string(file_counter++);
                files[fid] = enc;
                Json ref = Json::object();
                ref["fileId"] = fid;
                sm.encrypted_message = ref.dump();
            } else {
                sm.encrypted_message = enc;
            }
            messages.push_back(sm);

            if (fail_next_send_after_commit && type != "SELF_SYNC") {
                fail_next_send_after_commit = false;
                return { 0, "" }; /* Simulate dropped response AFTER server committed! */
            }

            Json r = Json::object();
            r["message"] = "Message accepted";
            r["id"] = sm.id;
            r["serverTimestamp"] = sm.server_timestamp;
            return { 202, r.dump() };
        }
        if (method == "GET" && path.compare(0, 9, "/messages") == 0) {
            int64_t since = 0;
            size_t limit = 100;
            size_t spos = path.find("since=");
            if (spos != std::string::npos) since = std::atoll(path.c_str() + spos + 6);
            size_t lpos = path.find("limit=");
            if (lpos != std::string::npos) limit = static_cast<size_t>(std::atoll(path.c_str() + lpos + 6));

            Json arr = Json::array();
            for (const auto &m : messages) {
                if (m.recipient == current_user && m.id > since) {
                    Json item = Json::object();
                    item["id"] = m.id;
                    item["senderAlias"] = m.sender;
                    item["recipientAlias"] = m.recipient;
                    item["type"] = m.type;
                    item["encryptedMessage"] = m.encrypted_message;
                    item["signature"] = m.signature;
                    item["serverTimestamp"] = m.server_timestamp;
                    if (!m.client_msg_id.empty()) item["clientMsgId"] = m.client_msg_id;
                    arr.push(std::move(item));
                    if (arr.arr.size() >= limit) break;
                }
            }
            return { 200, arr.dump() };
        }
        if (method == "GET" && path.compare(0, 7, "/files/") == 0) {
            if (fail_next_file_503) {
                fail_next_file_503 = false;
                return { 503, "{\"detail\":\"Temporary error\"}" };
            }
            std::string fid = path.substr(7);
            auto fit = files.find(fid);
            if (fit == files.end()) return { 404, "{\"detail\":\"File not found\"}" };
            Json r = Json::object();
            r["fileId"] = fid;
            r["encryptedContent"] = fit->second;
            return { 200, r.dump() };
        }
        return { 404, "{\"detail\":\"Not found\"}" };
    }

    int pump(sc_client *client) {
        int count = 0;
        while (true) {
            sc_http_request req{};
            sc_status rc = sc_client_next_http_request(client, &req);
            if (rc == SC_ERR_NOT_FOUND) break;
            CHECK(rc == SC_OK);
            auto [status, resp] = handle(req);
            sc_status frc = sc_client_feed_http_response(
                client, req.req_id, status,
                resp.empty() ? nullptr : reinterpret_cast<const uint8_t *>(resp.data()),
                resp.size());
            sc_http_request_free(&req);
            CHECK(frc == SC_OK || frc == SC_ERR_KEY_PIN_MISMATCH);
            ++count;
        }
        return count;
    }

    std::string makeWsFrame(const StoredMsg &m) const {
        Json item = Json::object();
        item["id"] = m.id;
        item["senderAlias"] = m.sender;
        item["recipientAlias"] = m.recipient;
        item["type"] = m.type;
        item["encryptedMessage"] = m.encrypted_message;
        item["signature"] = m.signature;
        item["serverTimestamp"] = m.server_timestamp;
        return item.dump();
    }
};

Json getMessages(sc_client *c, const char *peer, int64_t before_ts = 0, int64_t before_id = 0, uint32_t limit = 0) {
    char *raw = nullptr;
    CHECK(sc_client_get_messages_json(c, peer, before_ts, before_id, limit, &raw) == SC_OK);
    Json j;
    CHECK(Json::parse(raw, std::strlen(raw), j));
    sc_free(raw);
    return j;
}

Json getStatus(sc_client *c) {
    char *raw = nullptr;
    CHECK(sc_client_get_status_json(c, &raw) == SC_OK);
    Json j;
    CHECK(Json::parse(raw, std::strlen(raw), j));
    sc_free(raw);
    return j;
}

Json listChats(sc_client *c) {
    char *raw = nullptr;
    CHECK(sc_client_list_chats_json(c, &raw) == SC_OK);
    Json j;
    CHECK(Json::parse(raw, std::strlen(raw), j));
    sc_free(raw);
    return j;
}

void testVaultExportReconstructAndTamper() {
    std::printf("[1/5] Vault SCV1 export, reconstruct, wrong-passphrase & AAD tamper...\n");
    sc_client *c1 = nullptr;
    CHECK(sc_client_create("https://api.example.com", &c1) == SC_OK);
    CHECK(sc_client_set_kdf_params(c1, &kFastKdf) == SC_OK);
    CHECK(sc_client_create_identity(c1, "Alice_Test", "correct horse battery staple") == SC_OK);

    char *id1 = nullptr;
    CHECK(sc_client_export_identity(c1, &id1) == SC_OK);
    CHECK(std::string(id1).find("# SilentChat identity: alice_test\nsc2:") == 0);

    uint8_t *blob = nullptr;
    size_t blob_len = 0;
    CHECK(sc_client_export_state(c1, &blob, &blob_len) == SC_OK);
    CHECK(blob_len > 64 && std::memcmp(blob, "SCV1", 4) == 0);

    sc_client *c2 = nullptr;
    CHECK(sc_client_create("https://api.example.com", &c2) == SC_OK);
    /* Wrong passphrase fails cleanly */
    CHECK(sc_client_import_state(c2, blob, blob_len, "wrong password") == SC_ERR_WRONG_PASSPHRASE);
    CHECK(getStatus(c2)["unlocked"].asBool() == false);

    /* Tampering header AAD (e.g. KDF iterations byte) fails cleanly */
    std::vector<uint8_t> tampered(blob, blob + blob_len);
    tampered[12] ^= 0x01;
    CHECK(sc_client_import_state(c2, tampered.data(), tampered.size(), "correct horse battery staple") != SC_OK);

    /* Correct passphrase reconstructs exact identity */
    CHECK(sc_client_import_state(c2, blob, blob_len, "correct horse battery staple") == SC_OK);
    char *id2 = nullptr;
    CHECK(sc_client_export_identity(c2, &id2) == SC_OK);
    CHECK(std::string(id1) == std::string(id2));

    /* Import identity from backup text into a third client */
    sc_client *c3 = nullptr;
    CHECK(sc_client_create("https://api.example.com", &c3) == SC_OK);
    CHECK(sc_client_set_kdf_params(c3, &kFastKdf) == SC_OK);
    CHECK(sc_client_import_identity(c3, id1, nullptr, "another-pass") == SC_OK);
    CHECK(getStatus(c3)["alias"].asString() == "alice_test");
    CHECK(getStatus(c3)["publicKey"].asString() == getStatus(c1)["publicKey"].asString());

    sc_free(id1);
    sc_free(id2);
    sc_free(blob);
    sc_client_free(c1);
    sc_client_free(c2);
    sc_client_free(c3);
}

void testCrashSafeWalCompactionAndPassphraseChange() {
    std::printf("[2/5] Crash-safe POSIX WAL replay, compaction & passphrase change...\n");
    std::string dir = "/tmp/sc_test_wal_" + std::to_string(::getpid());
    sc_storage_ops ops{};
    CHECK(sc_fs_storage_create(dir.c_str(), &ops) == SC_OK);

    MockRelay relay;
    sc_client *alice = nullptr;
    sc_client *bob = nullptr;
    CHECK(sc_client_create("https://relay.local", &alice) == SC_OK);
    CHECK(sc_client_create("https://relay.local", &bob) == SC_OK);
    CHECK(sc_client_set_kdf_params(alice, &kFastKdf) == SC_OK);
    CHECK(sc_client_set_kdf_params(bob, &kFastKdf) == SC_OK);
    CHECK(sc_client_set_wal_compaction_threshold(alice, 10) == SC_OK);
    CHECK(sc_client_set_storage(alice, &ops) == SC_OK);

    CHECK(sc_client_create_identity(alice, "alice", "pass-one") == SC_OK);
    CHECK(sc_client_create_identity(bob, "bob", "bob-pass") == SC_OK);
    CHECK(sc_client_authenticate(alice) == SC_OK);
    CHECK(sc_client_authenticate(bob) == SC_OK);
    relay.pump(alice);
    relay.pump(bob);

    /* Send text + binary file from Alice to Bob */
    const uint8_t sample_png[16] = { 0x89, 'P', 'N', 'G', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    CHECK(sc_client_send_text(alice, "bob", "msg before crash", nullptr) == SC_OK);
    CHECK(sc_client_send_file(alice, "bob", "photo.png", "image/png", sample_png, sizeof(sample_png), nullptr) == SC_OK);
    relay.pump(alice);

    /* Verify WAL files exist (not yet compacted since threshold=10) */
    struct stat st{};
    CHECK(::stat((dir + "/wal/1.bin").c_str(), &st) == 0);
    Json st_before = getStatus(alice);
    CHECK(st_before["walSeq"].asInt() > st_before["vaultBaseSeq"].asInt());

    /* Simulate sudden crash (free without compacting!) */
    sc_client_free(alice);
    alice = nullptr;

    /* Reconstruct from storage (vault + WAL replay) */
    sc_client *recovered = nullptr;
    CHECK(sc_client_create("https://relay.local", &recovered) == SC_OK);
    CHECK(sc_client_set_kdf_params(recovered, &kFastKdf) == SC_OK);
    CHECK(sc_client_set_storage(recovered, &ops) == SC_OK);
    CHECK(sc_client_unlock_from_storage(recovered, "wrong") == SC_ERR_WRONG_PASSPHRASE);
    CHECK(sc_client_unlock_from_storage(recovered, "pass-one") == SC_OK);

    Json msgs = getMessages(recovered, "bob");
    CHECK(msgs.arr.size() == 2);
    CHECK(msgs.arr[0]["text"].asString() == "msg before crash");
    CHECK(msgs.arr[1]["attachment"]["name"].asString() == "photo.png");
    std::string blob_id = msgs.arr[1]["attachment"]["blobId"].asString();

    /* Change passphrase: vault re-keyed, WAL compacted, media blob STILL readable! */
    CHECK(sc_client_change_passphrase(recovered, "pass-two") == SC_OK);
    CHECK(::stat((dir + "/wal/1.bin").c_str(), &st) != 0); /* Old WAL cleaned up */

    sc_client_free(recovered);
    sc_client *reopened = nullptr;
    CHECK(sc_client_create("https://relay.local", &reopened) == SC_OK);
    CHECK(sc_client_set_storage(reopened, &ops) == SC_OK);
    CHECK(sc_client_unlock_from_storage(reopened, "pass-one") == SC_ERR_WRONG_PASSPHRASE);
    CHECK(sc_client_unlock_from_storage(reopened, "pass-two") == SC_OK);

    uint8_t *media_out = nullptr;
    size_t media_len = 0;
    CHECK(sc_client_read_media(reopened, blob_id.c_str(), &media_out, &media_len) == SC_OK);
    CHECK(media_len == sizeof(sample_png) && std::memcmp(media_out, sample_png, sizeof(sample_png)) == 0);
    sc_free(media_out);

    /* Wipe removes all disk blobs */
    CHECK(sc_client_wipe(reopened) == SC_OK);
    CHECK(::stat((dir + "/vault.bin").c_str(), &st) != 0);

    sc_client_free(reopened);
    sc_client_free(bob);
    sc_fs_storage_destroy(&ops);
    ::rmdir(dir.c_str());
}

void testIdempotentRetryAndAuthRefresh() {
    std::printf("[3/5] 401 auto-refresh, dropped-response retry & SELF_SYNC dedup...\n");
    MockRelay relay;
    sc_client *alice = nullptr;
    sc_client *bob = nullptr;
    CHECK(sc_client_create("https://relay.local", &alice) == SC_OK);
    CHECK(sc_client_create("https://relay.local", &bob) == SC_OK);
    CHECK(sc_client_set_kdf_params(alice, &kFastKdf) == SC_OK);
    CHECK(sc_client_set_kdf_params(bob, &kFastKdf) == SC_OK);

    CHECK(sc_client_create_identity(alice, "alice", "a") == SC_OK);
    CHECK(sc_client_create_identity(bob, "bob", "b") == SC_OK);
    CHECK(sc_client_authenticate(alice) == SC_OK);
    CHECK(sc_client_authenticate(bob) == SC_OK);
    relay.pump(alice);
    relay.pump(bob);

    /* 1. Force 401 on Alice's first send -> client must auto-refresh JWT & complete send! */
    relay.fail_next_auth_401 = true;
    CHECK(sc_client_send_text(alice, "bob", "auto-refreshed!", nullptr) == SC_OK);
    relay.pump(alice);
    Json am1 = getMessages(alice, "bob");
    CHECK(am1.arr.size() == 1 && !am1.arr[0].has("status"));

    /* 2. Force network drop AFTER server committed -> marks failed -> survives export/import -> retry dedups! */
    relay.fail_next_send_after_commit = true;
    char *cid = nullptr;
    CHECK(sc_client_send_text(alice, "bob", "only once", &cid) == SC_OK);
    relay.pump(alice);

    Json am2 = getMessages(alice, "bob");
    CHECK(am2.arr.size() == 2);
    CHECK(am2.arr[1]["status"].asString() == "failed");

    /* Export/import across crash while failed */
    uint8_t *vblob = nullptr;
    size_t vlen = 0;
    CHECK(sc_client_export_state(alice, &vblob, &vlen) == SC_OK);
    sc_client_free(alice);
    CHECK(sc_client_create("https://relay.local", &alice) == SC_OK);
    CHECK(sc_client_import_state(alice, vblob, vlen, "a") == SC_OK);
    sc_free(vblob);

    CHECK(getMessages(alice, "bob").arr[1]["status"].asString() == "failed");

    /* Retry reuses exact clientMsgId -> server returns existing receipt, zero duplicates! */
    CHECK(sc_client_retry_message(alice, "bob", cid) == SC_OK);
    relay.pump(alice);
    sc_free(cid);

    /* Sync Alice (receives her own SELF_SYNC copies) -> MUST NOT duplicate! */
    CHECK(sc_client_sync(alice) == SC_OK);
    relay.pump(alice);
    Json alice_final = getMessages(alice, "bob");
    CHECK(alice_final.arr.size() == 2);
    CHECK(!alice_final.arr[1].has("status"));

    /* Sync Bob -> MUST receive exactly 2 messages (never duplicated by Alice's retry!) */
    CHECK(sc_client_sync(bob) == SC_OK);
    relay.pump(bob);
    Json bob_final = getMessages(bob, "alice");
    CHECK(bob_final.arr.size() == 2);
    CHECK(bob_final.arr[0]["text"].asString() == "auto-refreshed!");
    CHECK(bob_final.arr[1]["text"].asString() == "only once");

    /* Verify Bob's unread state & mark_read */
    CHECK(listChats(bob).arr[0]["unread"].asBool() == true);
    CHECK(sc_client_mark_read(bob, "alice") == SC_OK);
    CHECK(listChats(bob).arr[0]["unread"].asBool() == false);

    sc_client_free(alice);
    sc_client_free(bob);
}

void testWsGapSafetyFileRetryAndTofuPinMismatch() {
    std::printf("[4/5] WS gap safety, transient 503 file retry & TOFU pin mismatch...\n");
    MockRelay relay;
    sc_client *alice = nullptr;
    sc_client *bob = nullptr;
    CHECK(sc_client_create("https://relay.local", &alice) == SC_OK);
    CHECK(sc_client_create("https://relay.local", &bob) == SC_OK);
    CHECK(sc_client_set_kdf_params(alice, &kFastKdf) == SC_OK);
    CHECK(sc_client_set_kdf_params(bob, &kFastKdf) == SC_OK);

    CHECK(sc_client_create_identity(alice, "alice", "a") == SC_OK);
    CHECK(sc_client_create_identity(bob, "bob", "b") == SC_OK);
    CHECK(sc_client_authenticate(alice) == SC_OK);
    CHECK(sc_client_authenticate(bob) == SC_OK);
    relay.pump(alice);
    relay.pump(bob);

    /* Alice sends FILE (#1) then TEXT (#2) */
    const uint8_t payload[] = "hello-encrypted-video-bytes";
    CHECK(sc_client_send_file(alice, "bob", "clip.mp4", "video/mp4", payload, sizeof(payload) - 1, nullptr) == SC_OK);
    relay.pump(alice);
    CHECK(sc_client_send_text(alice, "bob", "newer live text", nullptr) == SC_OK);
    relay.pump(alice);

    /* Find Alice's TEXT message to Bob and deliver ONLY that newer TEXT via WebSocket */
    std::string ws_text_frame;
    for (const auto &m : relay.messages) {
        if (m.recipient == "bob" && m.type == "TEXT") ws_text_frame = relay.makeWsFrame(m);
    }
    CHECK(!ws_text_frame.empty());
    CHECK(sc_client_feed_ws_frame(bob, ws_text_frame.data(), ws_text_frame.size()) == SC_OK);
    relay.pump(bob); /* Fetches Alice's key and decrypts TEXT */

    /* Bob sees the live TEXT, AND watermark MUST STILL BE 0 (WS never jumps watermark!) */
    CHECK(getMessages(bob, "alice").arr.size() == 1);
    CHECK(getStatus(bob)["lastMessageId"].asInt() == 0);

    /* Sync #1: file download fails transiently (503) -> watermark MUST NOT advance past FILE! */
    relay.fail_next_file_503 = true;
    CHECK(sc_client_sync(bob) == SC_OK);
    relay.pump(bob);
    CHECK(getStatus(bob)["lastMessageId"].asInt() == 0);
    CHECK(getMessages(bob, "alice").arr.size() == 1);

    /* Sync #2: file download succeeds -> both FILE and TEXT present, exact count 2, watermark advanced! */
    CHECK(sc_client_sync(bob) == SC_OK);
    relay.pump(bob);
    Json bmsgs = getMessages(bob, "alice");
    CHECK(bmsgs.arr.size() == 2);
    CHECK(bmsgs.arr[0]["attachment"]["name"].asString() == "clip.mp4");
    CHECK(bmsgs.arr[1]["text"].asString() == "newer live text");
    CHECK(getStatus(bob)["lastMessageId"].asInt() > 0);

    /* Verify Bob can decrypt the received file blob */
    uint8_t *fbytes = nullptr;
    size_t flen = 0;
    CHECK(sc_client_read_media(bob, bmsgs.arr[0]["attachment"]["blobId"].asString().c_str(), &fbytes, &flen) == SC_OK);
    CHECK(flen == sizeof(payload) - 1 && std::memcmp(fbytes, payload, flen) == 0);
    sc_free(fbytes);

    /* Now test TOFU key-pin mismatch: swap Bob's key on server, restart Alice from vault */
    sc_client *evil_bob = nullptr;
    CHECK(sc_client_create("https://relay.local", &evil_bob) == SC_OK);
    CHECK(sc_client_set_kdf_params(evil_bob, &kFastKdf) == SC_OK);
    CHECK(sc_client_create_identity(evil_bob, "evil", "e") == SC_OK);
    relay.users["bob"] = getStatus(evil_bob)["publicKey"].asString();

    uint8_t *ablob = nullptr;
    size_t alen = 0;
    CHECK(sc_client_export_state(alice, &ablob, &alen) == SC_OK);
    sc_client_free(alice);
    CHECK(sc_client_create("https://relay.local", &alice) == SC_OK);
    CHECK(sc_client_import_state(alice, ablob, alen, "a") == SC_OK);
    sc_free(ablob);

    /* Drain old events, attempt to send -> must trigger PIN_MISMATCH and block! */
    char *ev = nullptr;
    while (sc_client_poll_event(alice, &ev) == SC_OK) sc_free(ev);

    CHECK(sc_client_send_text(alice, "bob", "should be blocked", nullptr) == SC_OK);
    relay.pump(alice);

    bool saw_mismatch = false;
    while (sc_client_poll_event(alice, &ev) == SC_OK) {
        Json ej; CHECK(Json::parse(ev, std::strlen(ev), ej));
        if (ej["type"].asString() == "PIN_MISMATCH") saw_mismatch = true;
        sc_free(ev);
    }
    CHECK(saw_mismatch);
    Json am = getMessages(alice, "bob");
    CHECK(am.arr.back()["status"].asString() == "failed");

    /* Explicitly reset Bob's pin -> subsequent send succeeds */
    CHECK(sc_client_reset_peer_pin(alice, "bob") == SC_OK);
    CHECK(sc_client_send_text(alice, "bob", "after pin reset", nullptr) == SC_OK);
    relay.pump(alice);
    CHECK(!getMessages(alice, "bob").arr.back().has("status"));

    sc_client_free(alice);
    sc_client_free(bob);
    sc_client_free(evil_bob);
}

void testMessagePaginationAndPresence() {
    std::printf("[5/5] Message pagination, WS presence & WS URL helper...\n");
    MockRelay relay;
    sc_client *alice = nullptr;
    sc_client *bob = nullptr;
    CHECK(sc_client_create("https://relay.local", &alice) == SC_OK);
    CHECK(sc_client_create("https://relay.local", &bob) == SC_OK);
    CHECK(sc_client_set_kdf_params(alice, &kFastKdf) == SC_OK);
    CHECK(sc_client_set_kdf_params(bob, &kFastKdf) == SC_OK);
    CHECK(sc_client_create_identity(alice, "alice", "a") == SC_OK);
    CHECK(sc_client_create_identity(bob, "bob", "b") == SC_OK);
    CHECK(sc_client_authenticate(alice) == SC_OK);
    CHECK(sc_client_authenticate(bob) == SC_OK);
    relay.pump(alice);
    relay.pump(bob);

    char *ws_url = nullptr;
    CHECK(sc_client_get_ws_url(alice, &ws_url) == SC_OK);
    CHECK(std::string(ws_url).find("wss://relay.local/ws?token=jwt-alice-") == 0);
    sc_free(ws_url);

    /* Send 5 messages and paginate 2 at a time */
    for (int i = 1; i <= 5; ++i) {
        std::string txt = "m" + std::to_string(i);
        CHECK(sc_client_send_text(alice, "bob", txt.c_str(), nullptr) == SC_OK);
        relay.pump(alice);
    }

    Json p1 = getMessages(alice, "bob", 0, 0, 2);
    CHECK(p1.arr.size() == 2 && p1.arr[0]["text"].asString() == "m4" && p1.arr[1]["text"].asString() == "m5");
    Json p2 = getMessages(alice, "bob", p1.arr[0]["timestamp"].asInt(), p1.arr[0]["id"].asInt(), 2);
    CHECK(p2.arr.size() == 2 && p2.arr[0]["text"].asString() == "m2" && p2.arr[1]["text"].asString() == "m3");
    Json p3 = getMessages(alice, "bob", p2.arr[0]["timestamp"].asInt(), p2.arr[0]["id"].asInt(), 2);
    CHECK(p3.arr.size() == 1 && p3.arr[0]["text"].asString() == "m1");

    /* Feed presence update via WS */
    std::string presence = "{\"type\":\"online_status\",\"user\":\"bob\",\"status\":\"ONLINE\"}";
    CHECK(sc_client_feed_ws_frame(alice, presence.data(), presence.size()) == SC_OK);
    CHECK(listChats(alice).arr[0]["onlineStatus"].asString() == "ONLINE");

    sc_client_free(alice);
    sc_client_free(bob);
}

} // namespace

int main() {
    testVaultExportReconstructAndTamper();
    testCrashSafeWalCompactionAndPassphraseChange();
    testIdempotentRetryAndAuthRefresh();
    testWsGapSafetyFileRetryAndTofuPinMismatch();
    testMessagePaginationAndPresence();
    std::printf("ALL 5 LIBSILENTCLIENT TEST SUITES PASSED!\n");
    return 0;
}
