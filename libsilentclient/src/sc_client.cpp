#include "silent_client.h"
#include "silent.h"
#include "sc_codec.hpp"
#include "sc_json.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

using sc::Json;
using sc::VaultHeader;

constexpr uint8_t kCtxText     = 1u;
constexpr uint8_t kCtxFile     = 2u;
constexpr uint8_t kCtxSelfSync = 3u;
constexpr int64_t kFileRetentionMs = 48LL * 3600LL * 1000LL;
constexpr uint32_t kPollBatchLimit = 100u;

char *dupCStr(const std::string &s) {
    char *p = static_cast<char *>(std::malloc(s.size() + 1u));
    if (!p) return nullptr;
    if (!s.empty()) std::memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

bool isValidAlias(const std::string &alias) {
    if (alias.empty() || alias.size() > SILENT_MAX_ALIAS) return false;
    for (unsigned char c : alias) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::string toLowerTrim(const std::string &in) {
    size_t start = 0;
    while (start < in.size() && std::isspace(static_cast<unsigned char>(in[start]))) ++start;
    size_t end = in.size();
    while (end > start && std::isspace(static_cast<unsigned char>(in[end - 1]))) --end;
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(in[i]))));
    }
    return out;
}

bool decodeSc2(const std::string &bundle, std::vector<uint8_t> &out) {
    if (bundle.size() <= 4 || bundle.compare(0, 4, "sc2:") != 0) return false;
    return sc::base64Decode(bundle.substr(4), out);
}

std::string encodeSc2(const uint8_t *bytes, size_t len) {
    return "sc2:" + sc::base64Encode(bytes, len);
}

std::string computeBundleFingerprint(const std::vector<uint8_t> &pub_bytes) {
    return sc::sha256Base64(pub_bytes.data(), pub_bytes.size());
}

std::string makeDataUrl(const std::string &mime, const uint8_t *data, size_t len) {
    std::string m = mime.empty() ? "application/octet-stream" : mime;
    return "data:" + m + ";base64," + sc::base64Encode(data, len);
}

bool parseDataUrl(const std::string &url, std::string &out_mime, std::vector<uint8_t> &out_bytes) {
    if (url.compare(0, 5, "data:") != 0) return false;
    size_t comma = url.find(',');
    if (comma == std::string::npos) return false;
    std::string header = url.substr(5, comma - 5);
    size_t semi = header.find(';');
    out_mime = (semi == std::string::npos) ? header : header.substr(0, semi);
    if (out_mime.empty()) out_mime = "application/octet-stream";
    if (header.find(";base64") != std::string::npos) {
        return sc::base64Decode(url.substr(comma + 1), out_bytes);
    }
    std::string raw = url.substr(comma + 1);
    out_bytes.assign(raw.begin(), raw.end());
    return true;
}

struct AttachmentMeta {
    bool present = false;
    std::string blob_id;
    std::string name;
    std::string mime_type;
    uint64_t size = 0;

    Json toJson() const {
        Json j = Json::object();
        j["blobId"] = blob_id;
        j["name"] = name;
        j["type"] = mime_type;
        j["size"] = static_cast<int64_t>(size);
        return j;
    }

    static AttachmentMeta fromJson(const Json &j) {
        AttachmentMeta a;
        if (!j.isObject()) return a;
        a.present = true;
        if (auto *v = j.get("blobId")) a.blob_id = v->asString();
        if (auto *v = j.get("name")) a.name = v->asString();
        if (auto *v = j.get("type")) a.mime_type = v->asString();
        if (auto *v = j.get("size")) a.size = static_cast<uint64_t>(std::max<int64_t>(0, v->asInt()));
        return a;
    }
};

struct MessageRecord {
    int64_t local_id = 0;
    int64_t msg_id = 0;      /* 0 if none */
    int64_t order_id = 0;    /* 0 if none */
    int64_t timestamp = 0;   /* ms since epoch */
    std::string peer;
    std::string sender;      /* "Me" or peer alias */
    std::string text;
    std::string client_msg_id;
    std::string status;      /* "" (sent/received), "sending", "failed" */
    std::string error;
    AttachmentMeta attachment;

    std::string dedupKey() const {
        if (sender == "Me" && !client_msg_id.empty()) return "client:" + client_msg_id;
        if (msg_id > 0) return "msg:" + std::to_string(msg_id);
        return "local:" + std::to_string(local_id);
    }

    Json toJson() const {
        Json j = Json::object();
        j["id"] = local_id;
        if (msg_id > 0) j["msgId"] = msg_id;
        if (order_id > 0) j["orderId"] = order_id;
        j["timestamp"] = timestamp;
        j["peer"] = peer;
        j["sender"] = sender;
        j["text"] = text;
        if (!client_msg_id.empty()) j["clientMsgId"] = client_msg_id;
        if (!status.empty()) j["status"] = status;
        if (!error.empty()) j["error"] = error;
        if (attachment.present) j["attachment"] = attachment.toJson();
        return j;
    }

    static MessageRecord fromJson(const Json &j) {
        MessageRecord m;
        if (auto *v = j.get("id")) m.local_id = v->asInt();
        if (auto *v = j.get("msgId")) m.msg_id = v->asInt();
        if (auto *v = j.get("orderId")) m.order_id = v->asInt();
        if (auto *v = j.get("timestamp")) m.timestamp = v->asInt();
        if (auto *v = j.get("peer")) m.peer = v->asString();
        if (auto *v = j.get("sender")) m.sender = v->asString();
        if (auto *v = j.get("text")) m.text = v->asString();
        if (auto *v = j.get("clientMsgId")) m.client_msg_id = v->asString();
        if (auto *v = j.get("status")) m.status = v->asString();
        if (auto *v = j.get("error")) m.error = v->asString();
        if (auto *v = j.get("attachment"); v && v->isObject()) m.attachment = AttachmentMeta::fromJson(*v);
        return m;
    }
};

struct PeerPin {
    std::string fingerprint;
    int64_t pinned_at = 0;
};

struct RawServerMessage {
    int64_t id = 0;
    std::string sender_alias;
    std::string recipient_alias;
    std::string type;
    std::string encrypted_message;
    std::string signature;
    std::string server_timestamp;
    std::string client_msg_id;
};

enum class ReqKind {
    RegisterChallenge,
    RegisterComplete,
    LoginChallenge,
    LoginComplete,
    FetchKey,
    SendMessage,
    SendSelfSync,
    PollMessages,
    FetchFile
};

struct PendingHttp {
    uint64_t req_id = 0;
    ReqKind kind = ReqKind::PollMessages;
    std::string method;
    std::string path;
    bool needs_auth = true;
    bool retried_auth = false;
    std::string body;

    /* Context fields */
    std::string peer;
    std::string client_msg_id;
    int64_t poll_since = 0;
    uint64_t poll_batch_id = 0;
    size_t poll_item_index = 0;
    RawServerMessage raw_msg;
    bool from_poll = false;
};

struct PollBatch {
    uint64_t batch_id = 0;
    int64_t since = 0;
    std::vector<RawServerMessage> items;
    /* 0 = pending, 1 = succeeded, -1 = transient failure */
    std::vector<int> states;
};

struct QueuedOutgoing {
    std::string peer;
    std::string client_msg_id;
    std::string text;
    int64_t timestamp = 0;
    bool is_file = false;
    AttachmentMeta attachment;
};

} // namespace

struct sc_client {
    std::string server_url;
    sc_kdf_params kdf_cfg{ SC_DEFAULT_ARGON2_MEM_KIB, SC_DEFAULT_ARGON2_ITERS, SC_DEFAULT_ARGON2_LANES };
    uint32_t wal_compaction_threshold = 64u;

    bool has_storage = false;
    sc_storage_ops storage{};

    sc_event_cb event_cb = nullptr;
    void *event_cb_data = nullptr;

    /* Unlocked vault state */
    bool unlocked = false;
    VaultHeader vault_hdr{};
    std::array<uint8_t, sc::kVaultKeyLen> vault_key{};
    std::array<uint8_t, sc::kMediaKeyLen> media_master_key{};
    uint64_t vault_base_seq = 0;
    uint64_t wal_seq = 0;

    /* Identity */
    std::string alias;
    std::vector<uint8_t> secret_raw;
    std::vector<uint8_t> public_raw;
    silent_identity *identity_handle = nullptr;
    std::string token;
    bool needs_registration = false;

    /* Sync & Chat State */
    int64_t last_message_id = 0;
    int64_t next_local_id = 1;
    std::set<std::string> seen_signatures;
    std::map<std::string, PeerPin> peer_pins;
    std::map<std::string, std::vector<uint8_t>> peer_pub_cache;
    std::map<std::string, std::string> online_status;
    std::set<std::string> unread_peers;
    std::map<std::string, std::vector<MessageRecord>> chats;

    /* Fallback media store when no external storage_ops is set */
    std::map<std::string, std::vector<uint8_t>> memory_media;

    /* Sans-I/O runtime queues */
    uint64_t next_req_id = 1;
    uint64_t next_batch_id = 1;
    std::deque<PendingHttp> outbound_queue;
    std::map<uint64_t, PendingHttp> in_flight_http;
    std::deque<PendingHttp> auth_wait_queue;
    bool auth_in_progress = false;
    bool sync_in_progress = false;
    bool sync_queued_again = false;

    std::map<std::string, std::vector<QueuedOutgoing>> waiting_for_key_send;
    std::map<std::string, std::vector<PendingHttp>> waiting_for_key_recv;
    std::set<std::string> key_fetch_in_flight;
    std::set<int64_t> msg_in_flight;
    std::map<uint64_t, PollBatch> active_batches;

    std::deque<std::string> event_queue;

    ~sc_client() {
        clearSecrets();
    }

    void clearSecrets() noexcept {
        if (identity_handle) {
            silent_identity_free(identity_handle);
            identity_handle = nullptr;
        }
        sc::cleanse(vault_key.data(), vault_key.size());
        sc::cleanse(media_master_key.data(), media_master_key.size());
        sc::cleanseVector(secret_raw);
        public_raw.clear();
        sc::cleanseString(token);
        alias.clear();
        unlocked = false;
        needs_registration = false;
        vault_base_seq = 0;
        wal_seq = 0;
        last_message_id = 0;
        next_local_id = 1;
        seen_signatures.clear();
        peer_pins.clear();
        peer_pub_cache.clear();
        online_status.clear();
        unread_peers.clear();
        chats.clear();
        memory_media.clear();
        outbound_queue.clear();
        in_flight_http.clear();
        auth_wait_queue.clear();
        auth_in_progress = false;
        sync_in_progress = false;
        sync_queued_again = false;
        waiting_for_key_send.clear();
        waiting_for_key_recv.clear();
        key_fetch_in_flight.clear();
        msg_in_flight.clear();
        active_batches.clear();
    }

    void emitEvent(const Json &ev) {
        std::string dumped = ev.dump();
        if (event_cb) {
            event_cb(dumped.c_str(), event_cb_data);
        } else {
            event_queue.push_back(std::move(dumped));
        }
    }

    /* =====================================================================
     * Vault Serialization, Deserialization & WAL Deltas
     * ===================================================================== */
    std::string serializeVaultJson() const {
        Json root = Json::object();
        root["v"] = 1;
        root["vaultSeq"] = static_cast<int64_t>(wal_seq);
        root["alias"] = alias;
        root["secret"] = encodeSc2(secret_raw.data(), secret_raw.size());
        root["token"] = token;
        root["mediaMasterKey"] = sc::base64Encode(media_master_key.data(), media_master_key.size());
        root["lastMessageId"] = last_message_id;
        root["nextLocalId"] = next_local_id;

        Json sigs = Json::array();
        for (const auto &s : seen_signatures) sigs.push(s);
        root["seenSignatures"] = std::move(sigs);

        Json pins = Json::object();
        for (const auto &kv : peer_pins) {
            Json p = Json::object();
            p["fingerprint"] = kv.second.fingerprint;
            p["pinnedAt"] = kv.second.pinned_at;
            pins[kv.first] = std::move(p);
        }
        root["peerPins"] = std::move(pins);

        Json unread = Json::array();
        for (const auto &u : unread_peers) unread.push(u);
        root["unreadPeers"] = std::move(unread);

        Json chats_json = Json::object();
        for (const auto &kv : chats) {
            Json arr = Json::array();
            for (const auto &m : kv.second) arr.push(m.toJson());
            chats_json[kv.first] = std::move(arr);
        }
        root["chats"] = std::move(chats_json);
        return root.dump();
    }

    sc_status loadVaultJson(const std::string &json_str) {
        Json root;
        if (!Json::parse(json_str, root) || !root.isObject()) return SC_ERR_CORRUPT_VAULT;
        if (!root.get("v") || root.get("v")->asInt() != 1) return SC_ERR_CORRUPT_VAULT;

        std::string loaded_alias = root.get("alias") ? root.get("alias")->asString() : "";
        std::string loaded_secret_str = root.get("secret") ? root.get("secret")->asString() : "";
        std::string mmk_b64 = root.get("mediaMasterKey") ? root.get("mediaMasterKey")->asString() : "";
        if (!isValidAlias(loaded_alias)) return SC_ERR_CORRUPT_VAULT;

        std::vector<uint8_t> sec;
        if (!decodeSc2(loaded_secret_str, sec)) return SC_ERR_CORRUPT_VAULT;

        silent_identity *id_handle = nullptr;
        if (silent_identity_create(sec.data(), sec.size(), &id_handle) != SILENT_OK || !id_handle) {
            sc::cleanseVector(sec);
            return SC_ERR_CORRUPT_VAULT;
        }

        std::vector<uint8_t> pub(SILENT_MAX_PUBLIC);
        size_t pub_len = 0;
        if (silent_identity_public(id_handle, pub.data(), pub.size(), &pub_len) != SILENT_OK) {
            silent_identity_free(id_handle);
            sc::cleanseVector(sec);
            return SC_ERR_CRYPTO;
        }
        pub.resize(pub_len);

        std::vector<uint8_t> mmk;
        if (!sc::base64Decode(mmk_b64, mmk) || mmk.size() != sc::kMediaKeyLen) {
            silent_identity_free(id_handle);
            sc::cleanseVector(sec);
            sc::cleanseVector(mmk);
            return SC_ERR_CORRUPT_VAULT;
        }

        /* Commit parsed state atomically */
        if (identity_handle) silent_identity_free(identity_handle);
        identity_handle = id_handle;
        alias = std::move(loaded_alias);
        secret_raw = std::move(sec);
        public_raw = std::move(pub);
        std::memcpy(media_master_key.data(), mmk.data(), sc::kMediaKeyLen);
        sc::cleanseVector(mmk);

        token = root.get("token") ? root.get("token")->asString() : "";
        vault_base_seq = root.get("vaultSeq") ? static_cast<uint64_t>(std::max<int64_t>(0, root.get("vaultSeq")->asInt())) : 0u;
        wal_seq = vault_base_seq;
        last_message_id = root.get("lastMessageId") ? root.get("lastMessageId")->asInt() : 0;
        next_local_id = root.get("nextLocalId") ? std::max<int64_t>(1, root.get("nextLocalId")->asInt()) : 1;

        seen_signatures.clear();
        if (auto *arr = root.get("seenSignatures"); arr && arr->isArray()) {
            for (const auto &el : arr->arr) {
                if (el.isString()) seen_signatures.insert(el.asString());
            }
        }

        peer_pins.clear();
        if (auto *pins = root.get("peerPins"); pins && pins->isObject()) {
            for (const auto &kv : pins->obj) {
                if (!kv.second.isObject()) continue;
                PeerPin p;
                if (auto *fp = kv.second.get("fingerprint")) p.fingerprint = fp->asString();
                if (auto *pa = kv.second.get("pinnedAt")) p.pinned_at = pa->asInt();
                if (!p.fingerprint.empty()) peer_pins[kv.first] = std::move(p);
            }
        }

        unread_peers.clear();
        if (auto *arr = root.get("unreadPeers"); arr && arr->isArray()) {
            for (const auto &el : arr->arr) {
                if (el.isString()) unread_peers.insert(el.asString());
            }
        }

        chats.clear();
        if (auto *cj = root.get("chats"); cj && cj->isObject()) {
            for (const auto &kv : cj->obj) {
                if (!kv.second.isArray()) continue;
                std::vector<MessageRecord> list;
                list.reserve(kv.second.arr.size());
                for (const auto &el : kv.second.arr) {
                    if (!el.isObject()) continue;
                    MessageRecord m = MessageRecord::fromJson(el);
                    if (m.peer.empty()) m.peer = kv.first;
                    if (m.local_id >= next_local_id) next_local_id = m.local_id + 1;
                    list.push_back(std::move(m));
                }
                sortMessages(list);
                chats[kv.first] = std::move(list);
            }
        }
        return SC_OK;
    }

    static void sortMessages(std::vector<MessageRecord> &list) {
        std::sort(list.begin(), list.end(), [](const MessageRecord &a, const MessageRecord &b) {
            if (a.timestamp != b.timestamp) return a.timestamp < b.timestamp;
            int64_t oa = a.order_id > 0 ? a.order_id : (a.msg_id > 0 ? a.msg_id : INT64_MAX);
            int64_t ob = b.order_id > 0 ? b.order_id : (b.msg_id > 0 ? b.msg_id : INT64_MAX);
            if (oa != ob) return oa < ob;
            return a.local_id < b.local_id;
        });
    }

    /* Upsert message in RAM; returns true if added or updated meaningfully. */
    bool upsertMessageInMemory(MessageRecord msg, bool *out_was_new = nullptr) {
        if (msg.peer.empty()) return false;
        auto &list = chats[msg.peer];
        const std::string key = msg.dedupKey();

        for (auto &existing : list) {
            if (existing.dedupKey() == key) {
                if (out_was_new) *out_was_new = false;
                /* Never overwrite a confirmed sent message with a failed status */
                if (existing.status.empty() && msg.status == "failed") return false;
                /* Preserve original local_id and richer server fields */
                msg.local_id = existing.local_id;
                if (msg.msg_id == 0 && existing.msg_id > 0) msg.msg_id = existing.msg_id;
                if (msg.order_id == 0 && existing.order_id > 0) msg.order_id = existing.order_id;
                if (!msg.attachment.present && existing.attachment.present) msg.attachment = existing.attachment;
                /* If existing was confirmed and incoming is a duplicate SELF_SYNC with no changes */
                if (existing.status == msg.status &&
                    existing.msg_id == msg.msg_id &&
                    existing.order_id == msg.order_id &&
                    existing.timestamp == msg.timestamp &&
                    existing.text == msg.text) {
                    return false;
                }
                existing = std::move(msg);
                sortMessages(list);
                return true;
            }
        }

        if (msg.local_id <= 0) msg.local_id = next_local_id++;
        else if (msg.local_id >= next_local_id) next_local_id = msg.local_id + 1;
        if (out_was_new) *out_was_new = true;
        list.push_back(std::move(msg));
        sortMessages(list);
        return true;
    }

    sc_status applyDeltaJson(const Json &delta) {
        if (!delta.isObject() || !delta.get("op")) return SC_ERR_CORRUPT_VAULT;
        const std::string op = delta.get("op")->asString();
        if (op == "UPSERT_MSG") {
            auto *mj = delta.get("message");
            if (!mj || !mj->isObject()) return SC_ERR_CORRUPT_VAULT;
            MessageRecord m = MessageRecord::fromJson(*mj);
            upsertMessageInMemory(std::move(m));
            if (auto *u = delta.get("markUnread"); u && u->asBool() && !m.peer.empty()) {
                unread_peers.insert(mj->get("peer")->asString());
            }
        } else if (op == "INIT_PEER") {
            std::string peer = delta.get("peer") ? delta.get("peer")->asString() : "";
            if (!peer.empty()) chats[peer];
        } else if (op == "SET_TOKEN") {
            token = delta.get("token") ? delta.get("token")->asString() : "";
        } else if (op == "SET_WATERMARK") {
            int64_t wm = delta.get("lastMessageId") ? delta.get("lastMessageId")->asInt() : 0;
            if (wm > last_message_id) last_message_id = wm;
        } else if (op == "ADD_SEEN") {
            std::string sig = delta.get("sig") ? delta.get("sig")->asString() : "";
            if (!sig.empty()) seen_signatures.insert(sig);
        } else if (op == "SET_PIN") {
            std::string peer = delta.get("peer") ? delta.get("peer")->asString() : "";
            std::string fp = delta.get("fingerprint") ? delta.get("fingerprint")->asString() : "";
            int64_t pa = delta.get("pinnedAt") ? delta.get("pinnedAt")->asInt() : 0;
            if (!peer.empty() && !fp.empty()) peer_pins[peer] = PeerPin{ fp, pa };
        } else if (op == "DEL_PIN") {
            std::string peer = delta.get("peer") ? delta.get("peer")->asString() : "";
            if (peer.empty()) peer_pins.clear();
            else peer_pins.erase(peer);
        } else if (op == "MARK_READ") {
            std::string peer = delta.get("peer") ? delta.get("peer")->asString() : "";
            unread_peers.erase(peer);
        } else {
            return SC_ERR_CORRUPT_VAULT;
        }
        return SC_OK;
    }

    sc_status writeFullVaultToStorage() {
        if (!has_storage || !storage.write_blob || !unlocked) return SC_OK;
        std::string pt = serializeVaultJson();
        std::vector<uint8_t> blob;
        sc_status rc = sc::sealVaultBlob(vault_hdr, vault_key.data(), pt, blob);
        sc::cleanseString(pt);
        if (rc != SC_OK) return rc;

        if (storage.write_blob("vault", blob.data(), blob.size(), storage.user_data) != 0) {
            return SC_ERR_STORAGE;
        }
        uint64_t old_base = vault_base_seq;
        vault_base_seq = wal_seq;
        if (storage.delete_blob) {
            for (uint64_t s = old_base + 1u; s <= vault_base_seq; ++s) {
                std::string key = "wal/" + std::to_string(s);
                storage.delete_blob(key.c_str(), storage.user_data);
            }
        }
        return SC_OK;
    }

    sc_status persistDelta(const Json &delta) {
        if (!unlocked) return SC_ERR_STATE;
        ++wal_seq;
        if (!has_storage || !storage.write_blob) return SC_OK;

        if (wal_compaction_threshold == 0u ||
            (wal_seq - vault_base_seq) >= wal_compaction_threshold) {
            return writeFullVaultToStorage();
        }

        std::string dumped = delta.dump();
        std::vector<uint8_t> wal_blob;
        sc_status rc = sc::sealWalBlob(vault_key.data(), wal_seq, dumped, wal_blob);
        sc::cleanseString(dumped);
        if (rc != SC_OK) return rc;

        std::string key = "wal/" + std::to_string(wal_seq);
        if (storage.write_blob(key.c_str(), wal_blob.data(), wal_blob.size(), storage.user_data) != 0) {
            return SC_ERR_STORAGE;
        }
        return SC_OK;
    }

    sc_status storeMedia(const std::string &blob_id, const uint8_t *data, size_t len) {
        std::vector<uint8_t> encrypted;
        sc_status rc = sc::sealMediaBlob(media_master_key.data(), blob_id, data, len, encrypted);
        if (rc != SC_OK) return rc;
        if (has_storage && storage.write_blob) {
            std::string key = "media/" + blob_id;
            if (storage.write_blob(key.c_str(), encrypted.data(), encrypted.size(), storage.user_data) != 0) {
                return SC_ERR_STORAGE;
            }
            return SC_OK;
        }
        memory_media[blob_id] = std::move(encrypted);
        return SC_OK;
    }

    sc_status loadMedia(const std::string &blob_id, std::vector<uint8_t> &out_data) const {
        if (has_storage && storage.read_blob) {
            std::string key = "media/" + blob_id;
            uint8_t *raw = nullptr;
            size_t raw_len = 0;
            int r = storage.read_blob(key.c_str(), &raw, &raw_len, storage.user_data);
            if (r == SC_ERR_NOT_FOUND) return SC_ERR_NOT_FOUND;
            if (r != 0 || !raw) {
                std::free(raw);
                return SC_ERR_STORAGE;
            }
            sc_status rc = sc::openMediaBlob(media_master_key.data(), blob_id, raw, raw_len, out_data);
            std::free(raw);
            return rc;
        }
        auto it = memory_media.find(blob_id);
        if (it == memory_media.end()) return SC_ERR_NOT_FOUND;
        return sc::openMediaBlob(media_master_key.data(), blob_id, it->second.data(), it->second.size(), out_data);
    }

    /* =====================================================================
     * Crypto Helpers (libsilent)
     * ===================================================================== */
    sc_status signAuth(uint8_t purpose, const std::string &nonce, std::string &out_sig_b64) const {
        if (!identity_handle) return SC_ERR_STATE;
        std::vector<uint8_t> sig(SILENT_MAX_SIGNATURE);
        size_t sig_len = 0;
        silent_status rc = silent_auth_sign(
            identity_handle, purpose,
            reinterpret_cast<const uint8_t *>(alias.data()), alias.size(),
            reinterpret_cast<const uint8_t *>(nonce.data()), nonce.size(),
            sig.data(), sig.size(), &sig_len);
        if (rc != SILENT_OK) return SC_ERR_CRYPTO;
        out_sig_b64 = sc::base64Encode(sig.data(), sig_len);
        return SC_OK;
    }

    sc_status sealEnvelope(
        const std::vector<uint8_t> &recipient_pub,
        uint8_t context,
        const std::string &plaintext,
        std::string &out_encrypted_b64,
        std::string &out_signature_b64) const {
        if (!identity_handle) return SC_ERR_STATE;
        silent_suite_info info{};
        if (silent_get_suite_info(silent_identity_suite(identity_handle), &info) != SILENT_OK) {
            return SC_ERR_CRYPTO;
        }
        std::vector<uint8_t> env(info.overhead + plaintext.size());
        size_t env_len = 0;
        silent_status rc = silent_seal(
            identity_handle,
            recipient_pub.data(), recipient_pub.size(),
            context,
            plaintext.empty() ? nullptr : reinterpret_cast<const uint8_t *>(plaintext.data()),
            plaintext.size(),
            env.data(), env.size(), &env_len);
        if (rc != SILENT_OK || env_len < info.sig_len) return SC_ERR_CRYPTO;
        out_signature_b64 = sc::base64Encode(env.data(), info.sig_len);
        out_encrypted_b64 = sc::base64Encode(env.data() + info.sig_len, env_len - info.sig_len);
        return SC_OK;
    }

    sc_status openEnvelope(
        const std::vector<uint8_t> &sender_pub,
        uint8_t context,
        const std::string &encrypted_b64,
        const std::string &signature_b64,
        std::string &out_plaintext) const {
        if (!identity_handle) return SC_ERR_STATE;
        std::vector<uint8_t> sig_bytes, body_bytes;
        if (!sc::base64Decode(signature_b64, sig_bytes) || !sc::base64Decode(encrypted_b64, body_bytes)) {
            return SC_ERR_PARSE;
        }
        std::vector<uint8_t> env;
        env.reserve(sig_bytes.size() + body_bytes.size());
        env.insert(env.end(), sig_bytes.begin(), sig_bytes.end());
        env.insert(env.end(), body_bytes.begin(), body_bytes.end());

        silent_suite_info sender_info{};
        if (sender_pub.empty() || silent_get_suite_info(sender_pub[0], &sender_info) != SILENT_OK) {
            return SC_ERR_CRYPTO;
        }
        if (env.size() < sender_info.overhead) return SC_ERR_PARSE;

        size_t pt_cap = env.size() - sender_info.overhead;
        std::vector<uint8_t> pt(pt_cap);
        size_t pt_len = 0;
        silent_status rc = silent_open(
            identity_handle,
            sender_pub.data(), sender_pub.size(),
            context,
            env.data(), env.size(),
            pt_cap > 0 ? pt.data() : nullptr, pt_cap, &pt_len);
        if (rc != SILENT_OK) {
            sc::cleanseVector(pt);
            return SC_ERR_CRYPTO;
        }
        out_plaintext.assign(reinterpret_cast<const char *>(pt.data()), pt_len);
        sc::cleanseVector(pt);
        return SC_OK;
    }

    /* =====================================================================
     * HTTP Queueing & Auth Flow
     * ===================================================================== */
    uint64_t enqueueHttp(PendingHttp req) {
        req.req_id = next_req_id++;
        if (req.needs_auth && auth_in_progress) {
            auth_wait_queue.push_back(std::move(req));
            return auth_wait_queue.back().req_id;
        }
        outbound_queue.push_back(std::move(req));
        return outbound_queue.back().req_id;
    }

    void flushAuthWaitQueue(bool succeeded) {
        auth_in_progress = false;
        while (!auth_wait_queue.empty()) {
            PendingHttp req = std::move(auth_wait_queue.front());
            auth_wait_queue.pop_front();
            if (succeeded) {
                outbound_queue.push_back(std::move(req));
            } else {
                handleHttpFailure(req, 401, "Authentication failed");
            }
        }
    }

    void startAuthFlow(bool force_register) {
        if (auth_in_progress) return;
        auth_in_progress = true;
        Json body = Json::object();
        body["alias"] = alias;
        PendingHttp req;
        req.kind = force_register ? ReqKind::RegisterChallenge : ReqKind::LoginChallenge;
        req.method = "POST";
        req.path = force_register ? "/auth/register-challenge" : "/auth/login-challenge";
        req.needs_auth = false;
        req.body = body.dump();
        req.req_id = next_req_id++;
        outbound_queue.push_front(std::move(req));
    }

    void ensurePeerKey(const std::string &peer) {
        if (peer == alias || peer_pub_cache.count(peer)) return;
        if (key_fetch_in_flight.count(peer)) return;
        key_fetch_in_flight.insert(peer);
        PendingHttp req;
        req.kind = ReqKind::FetchKey;
        req.method = "GET";
        req.path = "/keys/" + peer;
        req.needs_auth = true;
        req.peer = peer;
        enqueueHttp(std::move(req));
    }

    void sealAndQueueOutgoing(const QueuedOutgoing &out, const std::vector<uint8_t> &peer_pub) {
        std::string plaintext;
        uint8_t ctx = out.is_file ? kCtxFile : kCtxText;
        std::string type_str = out.is_file ? "FILE" : "TEXT";

        if (out.is_file) {
            std::vector<uint8_t> raw_media;
            sc_status rc = loadMedia(out.attachment.blob_id, raw_media);
            if (rc != SC_OK) {
                markOutgoingFailed(out.peer, out.client_msg_id, "Could not load local attachment data");
                return;
            }
            Json att = Json::object();
            att["type"] = out.attachment.mime_type;
            att["name"] = out.attachment.name;
            att["size"] = static_cast<int64_t>(out.attachment.size);
            att["data"] = makeDataUrl(out.attachment.mime_type, raw_media.data(), raw_media.size());
            sc::cleanseVector(raw_media);
            plaintext = att.dump();
        } else {
            plaintext = out.text;
        }

        std::string enc_b64, sig_b64;
        sc_status rc = sealEnvelope(peer_pub, ctx, plaintext, enc_b64, sig_b64);
        sc::cleanseString(plaintext);
        if (rc != SC_OK) {
            markOutgoingFailed(out.peer, out.client_msg_id, "Encryption failed");
            return;
        }

        Json body = Json::object();
        body["recipientAlias"] = out.peer;
        body["type"] = type_str;
        body["clientMsgId"] = out.client_msg_id;
        body["encryptedMessage"] = std::move(enc_b64);
        body["signature"] = std::move(sig_b64);

        PendingHttp req;
        req.kind = ReqKind::SendMessage;
        req.method = "POST";
        req.path = "/messages";
        req.needs_auth = true;
        req.body = body.dump();
        req.peer = out.peer;
        req.client_msg_id = out.client_msg_id;
        enqueueHttp(std::move(req));
    }

    void markOutgoingFailed(const std::string &peer, const std::string &client_msg_id, const std::string &err_msg) {
        auto it = chats.find(peer);
        if (it == chats.end()) return;
        for (auto &m : it->second) {
            if (m.sender == "Me" && m.client_msg_id == client_msg_id) {
                if (m.status.empty()) return; /* Already confirmed sent */
                m.status = "failed";
                m.error = err_msg;
                Json delta = Json::object();
                delta["op"] = "UPSERT_MSG";
                delta["message"] = m.toJson();
                persistDelta(delta);
                Json ev = Json::object();
                ev["type"] = "MESSAGE_UPDATED";
                ev["peer"] = peer;
                ev["message"] = m.toJson();
                emitEvent(ev);
                return;
            }
        }
    }

    void queueSelfSync(const MessageRecord &m) {
        Json payload = Json::object();
        payload["kind"] = m.attachment.present ? "FILE" : "TEXT";
        payload["targetAlias"] = m.peer;
        payload["timestamp"] = m.timestamp;
        if (m.order_id > 0) payload["orderId"] = m.order_id;
        payload["clientMsgId"] = m.client_msg_id;
        if (m.attachment.present) {
            std::vector<uint8_t> raw_media;
            if (loadMedia(m.attachment.blob_id, raw_media) != SC_OK) return;
            Json att = Json::object();
            att["type"] = m.attachment.mime_type;
            att["name"] = m.attachment.name;
            att["size"] = static_cast<int64_t>(m.attachment.size);
            att["data"] = makeDataUrl(m.attachment.mime_type, raw_media.data(), raw_media.size());
            sc::cleanseVector(raw_media);
            payload["attachment"] = std::move(att);
        } else {
            payload["text"] = m.text;
        }

        std::string pt = payload.dump();
        std::string enc_b64, sig_b64;
        sc_status rc = sealEnvelope(public_raw, kCtxSelfSync, pt, enc_b64, sig_b64);
        sc::cleanseString(pt);
        if (rc != SC_OK) return;

        Json body = Json::object();
        body["recipientAlias"] = alias;
        body["type"] = "SELF_SYNC";
        body["clientMsgId"] = m.client_msg_id;
        body["encryptedMessage"] = std::move(enc_b64);
        body["signature"] = std::move(sig_b64);

        PendingHttp req;
        req.kind = ReqKind::SendSelfSync;
        req.method = "POST";
        req.path = "/messages";
        req.needs_auth = true;
        req.body = body.dump();
        req.peer = m.peer;
        req.client_msg_id = m.client_msg_id;
        enqueueHttp(std::move(req));
    }

    /* =====================================================================
     * Incoming Message Processing & Contiguous Poll Watermark
     * ===================================================================== */
    static bool parseRawServerMessage(const Json &j, RawServerMessage &out) {
        if (!j.isObject()) return false;
        if (auto *v = j.get("id")) out.id = v->asInt();
        if (auto *v = j.get("senderAlias")) out.sender_alias = v->asString();
        if (auto *v = j.get("recipientAlias")) out.recipient_alias = v->asString();
        if (auto *v = j.get("type")) out.type = v->asString();
        if (auto *v = j.get("encryptedMessage")) out.encrypted_message = v->asString();
        if (auto *v = j.get("signature")) out.signature = v->asString();
        if (auto *v = j.get("serverTimestamp")) out.server_timestamp = v->asString();
        if (auto *v = j.get("clientMsgId")) out.client_msg_id = v->asString();
        return !out.type.empty();
    }

    void completePollItem(uint64_t batch_id, size_t idx, int result_state) {
        auto it = active_batches.find(batch_id);
        if (it == active_batches.end()) return;
        PollBatch &batch = it->second;
        if (idx < batch.states.size()) batch.states[idx] = result_state;

        /* Wait until all items in this batch have resolved (succeeded or failed). */
        for (int st : batch.states) {
            if (st == 0) return;
        }

        int64_t checkpoint = batch.since;
        bool had_failure = false;
        for (size_t i = 0; i < batch.items.size(); ++i) {
            if (batch.states[i] < 0) {
                had_failure = true;
                break;
            }
            if (batch.items[i].id > checkpoint) checkpoint = batch.items[i].id;
        }

        if (checkpoint > last_message_id) {
            last_message_id = checkpoint;
            Json delta = Json::object();
            delta["op"] = "SET_WATERMARK";
            delta["lastMessageId"] = last_message_id;
            persistDelta(delta);
        }

        size_t count = batch.items.size();
        active_batches.erase(it);

        if (!had_failure && count >= kPollBatchLimit && checkpoint > batch.since) {
            /* Drain next page immediately */
            enqueuePollPage(checkpoint);
            return;
        }

        sync_in_progress = false;
        Json ev = Json::object();
        ev["type"] = "SYNC_STATE";
        ev["syncing"] = false;
        ev["lastMessageId"] = last_message_id;
        ev["hadError"] = had_failure;
        emitEvent(ev);

        if (sync_queued_again && !had_failure) {
            sync_queued_again = false;
            enqueueSync();
        }
    }

    void finishDecryptAndStore(
        const RawServerMessage &raw,
        const std::vector<uint8_t> &sender_pub,
        const std::string &ciphertext_b64,
        bool from_poll,
        uint64_t batch_id,
        size_t item_idx) {
        if (raw.id > 0) msg_in_flight.erase(raw.id);

        uint8_t ctx = kCtxText;
        if (raw.type == "FILE") ctx = kCtxFile;
        else if (raw.type == "SELF_SYNC") ctx = kCtxSelfSync;

        std::string sig_key = "sha256:" + sc::sha256Base64(
            reinterpret_cast<const uint8_t *>(raw.signature.data()), raw.signature.size());
        if (seen_signatures.count(sig_key)) {
            if (from_poll) completePollItem(batch_id, item_idx, 1);
            return;
        }

        std::string plaintext;
        sc_status rc = openEnvelope(sender_pub, ctx, ciphertext_b64, raw.signature, plaintext);
        if (rc != SC_OK) {
            /* Corrupt/invalid envelope cannot be fixed by retrying; mark processed */
            if (from_poll) completePollItem(batch_id, item_idx, 1);
            return;
        }

        int64_t server_ts = sc::parseIsoTimestampMs(raw.server_timestamp);
        if (server_ts <= 0) server_ts = sc::nowMs();

        MessageRecord rec;
        rec.msg_id = raw.id;
        rec.order_id = raw.id;
        rec.timestamp = server_ts;

        bool is_self_sync = (raw.type == "SELF_SYNC");
        if (is_self_sync) {
            Json payload;
            if (!Json::parse(plaintext, payload) || !payload.isObject()) {
                sc::cleanseString(plaintext);
                if (from_poll) completePollItem(batch_id, item_idx, 1);
                return;
            }
            sc::cleanseString(plaintext);
            std::string target = payload.get("targetAlias") ? payload.get("targetAlias")->asString() : "";
            std::string kind = payload.get("kind") ? payload.get("kind")->asString() : "";
            if (target.empty() || (kind != "TEXT" && kind != "FILE")) {
                if (from_poll) completePollItem(batch_id, item_idx, 1);
                return;
            }
            rec.peer = target;
            rec.sender = "Me";
            rec.client_msg_id = payload.get("clientMsgId") ? payload.get("clientMsgId")->asString() : raw.client_msg_id;
            int64_t oid = payload.get("orderId") ? payload.get("orderId")->asInt() : 0;
            if (oid > 0) {
                rec.order_id = oid;
                int64_t pts = payload.get("timestamp") ? payload.get("timestamp")->asInt() : 0;
                if (pts > 0) rec.timestamp = pts;
            }
            if (kind == "TEXT") {
                rec.text = payload.get("text") ? payload.get("text")->asString() : "";
            } else {
                auto *att = payload.get("attachment");
                if (att && att->isObject()) {
                    if (!ingestAttachmentObject(*att, rec.attachment)) {
                        if (from_poll) completePollItem(batch_id, item_idx, -1);
                        return;
                    }
                }
            }
        } else if (raw.type == "FILE") {
            Json att;
            if (!Json::parse(plaintext, att) || !att.isObject()) {
                sc::cleanseString(plaintext);
                if (from_poll) completePollItem(batch_id, item_idx, 1);
                return;
            }
            sc::cleanseString(plaintext);
            rec.peer = raw.sender_alias;
            rec.sender = raw.sender_alias;
            if (!ingestAttachmentObject(att, rec.attachment)) {
                if (from_poll) completePollItem(batch_id, item_idx, -1);
                return;
            }
        } else {
            rec.peer = raw.sender_alias;
            rec.sender = raw.sender_alias;
            rec.text = std::move(plaintext);
        }

        seen_signatures.insert(sig_key);
        {
            Json seen_delta = Json::object();
            seen_delta["op"] = "ADD_SEEN";
            seen_delta["sig"] = sig_key;
            persistDelta(seen_delta);
        }

        bool was_new = false;
        std::string target_peer = rec.peer;
        std::string msg_sender = rec.sender;
        bool changed = upsertMessageInMemory(rec, &was_new);
        if (changed) {
            /* Fetch persisted copy (with assigned local_id) */
            const MessageRecord *stored_ptr = nullptr;
            std::string key = rec.dedupKey();
            for (const auto &m : chats[target_peer]) {
                if (m.dedupKey() == key) { stored_ptr = &m; break; }
            }
            bool mark_unread = (!is_self_sync && msg_sender != "Me");
            if (mark_unread) unread_peers.insert(target_peer);

            if (stored_ptr) {
                Json delta = Json::object();
                delta["op"] = "UPSERT_MSG";
                delta["message"] = stored_ptr->toJson();
                if (mark_unread) delta["markUnread"] = true;
                persistDelta(delta);

                Json ev = Json::object();
                ev["type"] = was_new ? "MESSAGE_ADDED" : "MESSAGE_UPDATED";
                ev["peer"] = target_peer;
                ev["message"] = stored_ptr->toJson();
                emitEvent(ev);
            }
            if (mark_unread) {
                Json uev = Json::object();
                uev["type"] = "UNREAD_CHANGED";
                uev["peer"] = target_peer;
                uev["unread"] = true;
                emitEvent(uev);
            }
        }

        if (from_poll) completePollItem(batch_id, item_idx, 1);
    }

    bool ingestAttachmentObject(const Json &att, AttachmentMeta &out_meta) {
        std::string data_url = att.get("data") ? att.get("data")->asString() : "";
        std::string mime = att.get("type") ? att.get("type")->asString() : "";
        std::string name = att.get("name") ? att.get("name")->asString() : "file";
        std::vector<uint8_t> bytes;
        std::string parsed_mime;
        if (!parseDataUrl(data_url, parsed_mime, bytes)) return false;
        if (mime.empty() || mime == "application/octet-stream") mime = parsed_mime;

        std::string blob_id = sc::generateUuidV4();
        if (blob_id.empty()) return false;
        if (storeMedia(blob_id, bytes.data(), bytes.size()) != SC_OK) {
            sc::cleanseVector(bytes);
            return false;
        }
        out_meta.present = true;
        out_meta.blob_id = blob_id;
        out_meta.name = name;
        out_meta.mime_type = mime;
        out_meta.size = bytes.size();
        sc::cleanseVector(bytes);
        return true;
    }

    void processServerMessageWithKey(
        const RawServerMessage &raw,
        const std::vector<uint8_t> &sender_pub,
        bool from_poll,
        uint64_t batch_id,
        size_t item_idx) {
        if (raw.type == "FILE") {
            Json ref;
            if (!Json::parse(raw.encrypted_message, ref) || !ref.isObject() || !ref.get("fileId")) {
                if (raw.id > 0) msg_in_flight.erase(raw.id);
                if (from_poll) completePollItem(batch_id, item_idx, 1);
                return;
            }
            std::string file_id = ref.get("fileId")->asString();
            PendingHttp req;
            req.kind = ReqKind::FetchFile;
            req.method = "GET";
            req.path = "/files/" + file_id;
            req.needs_auth = true;
            req.peer = raw.sender_alias;
            req.raw_msg = raw;
            req.from_poll = from_poll;
            req.poll_batch_id = batch_id;
            req.poll_item_index = item_idx;
            enqueueHttp(std::move(req));
            return;
        }
        finishDecryptAndStore(raw, sender_pub, raw.encrypted_message, from_poll, batch_id, item_idx);
    }

    void ingestServerMessage(const RawServerMessage &raw, bool from_poll, uint64_t batch_id, size_t item_idx) {
        if (raw.type != "TEXT" && raw.type != "FILE" && raw.type != "SELF_SYNC") {
            if (from_poll) completePollItem(batch_id, item_idx, 1);
            return;
        }
        bool sender_is_self = (raw.sender_alias == alias);
        bool is_self_sync = (raw.type == "SELF_SYNC");
        if (sender_is_self != is_self_sync) {
            if (from_poll) completePollItem(batch_id, item_idx, 1);
            return;
        }

        std::string sig_key = "sha256:" + sc::sha256Base64(
            reinterpret_cast<const uint8_t *>(raw.signature.data()), raw.signature.size());
        if (seen_signatures.count(sig_key)) {
            if (from_poll) completePollItem(batch_id, item_idx, 1);
            return;
        }

        if (raw.id > 0 && msg_in_flight.count(raw.id)) {
            /* Already being processed (e.g. arrived over WS while Poll also saw it) */
            if (from_poll) completePollItem(batch_id, item_idx, 1);
            return;
        }
        if (raw.id > 0) msg_in_flight.insert(raw.id);

        if (is_self_sync) {
            processServerMessageWithKey(raw, public_raw, from_poll, batch_id, item_idx);
            return;
        }

        auto kit = peer_pub_cache.find(raw.sender_alias);
        if (kit != peer_pub_cache.end()) {
            processServerMessageWithKey(raw, kit->second, from_poll, batch_id, item_idx);
            return;
        }

        PendingHttp deferred;
        deferred.raw_msg = raw;
        deferred.from_poll = from_poll;
        deferred.poll_batch_id = batch_id;
        deferred.poll_item_index = item_idx;
        waiting_for_key_recv[raw.sender_alias].push_back(std::move(deferred));
        ensurePeerKey(raw.sender_alias);
    }

    void enqueuePollPage(int64_t since) {
        PendingHttp req;
        req.kind = ReqKind::PollMessages;
        req.method = "GET";
        req.path = "/messages?since=" + std::to_string(since) +
                   "&limit=" + std::to_string(kPollBatchLimit) +
                   "&timeout_seconds=0";
        req.needs_auth = true;
        req.poll_since = since;
        enqueueHttp(std::move(req));
    }

    void enqueueSync() {
        if (!unlocked) return;
        if (sync_in_progress) {
            sync_queued_again = true;
            return;
        }
        sync_in_progress = true;
        Json ev = Json::object();
        ev["type"] = "SYNC_STATE";
        ev["syncing"] = true;
        emitEvent(ev);
        enqueuePollPage(last_message_id);
    }

    /* =====================================================================
     * HTTP Response Dispatcher
     * ===================================================================== */
    static std::string extractApiError(const std::string &body, int status, const std::string &fallback) {
        Json j;
        if (Json::parse(body, j) && j.isObject()) {
            if (auto *d = j.get("detail"); d && d->isString() && !d->asString().empty()) {
                return d->asString();
            }
        }
        if (status <= 0) return fallback + " (network error)";
        return fallback + " (HTTP " + std::to_string(status) + ")";
    }

    void handleHttpFailure(const PendingHttp &req, int status, const std::string &reason) {
        switch (req.kind) {
            case ReqKind::RegisterChallenge:
            case ReqKind::RegisterComplete:
            case ReqKind::LoginChallenge:
            case ReqKind::LoginComplete: {
                flushAuthWaitQueue(false);
                Json ev = Json::object();
                ev["type"] = "ERROR";
                ev["scope"] = "auth";
                ev["message"] = reason;
                emitEvent(ev);
                break;
            }
            case ReqKind::FetchKey: {
                key_fetch_in_flight.erase(req.peer);
                auto sit = waiting_for_key_send.find(req.peer);
                if (sit != waiting_for_key_send.end()) {
                    auto list = std::move(sit->second);
                    waiting_for_key_send.erase(sit);
                    for (const auto &out : list) {
                        markOutgoingFailed(out.peer, out.client_msg_id, reason);
                    }
                }
                auto rit = waiting_for_key_recv.find(req.peer);
                if (rit != waiting_for_key_recv.end()) {
                    auto list = std::move(rit->second);
                    waiting_for_key_recv.erase(rit);
                    for (const auto &d : list) {
                        if (d.raw_msg.id > 0) msg_in_flight.erase(d.raw_msg.id);
                        if (d.from_poll) completePollItem(d.poll_batch_id, d.poll_item_index, -1);
                    }
                }
                Json ev = Json::object();
                ev["type"] = "ERROR";
                ev["scope"] = "keys";
                ev["peer"] = req.peer;
                ev["message"] = reason;
                emitEvent(ev);
                break;
            }
            case ReqKind::SendMessage:
                markOutgoingFailed(req.peer, req.client_msg_id, reason);
                break;
            case ReqKind::SendSelfSync:
                break;
            case ReqKind::PollMessages: {
                sync_in_progress = false;
                Json ev = Json::object();
                ev["type"] = "SYNC_STATE";
                ev["syncing"] = false;
                ev["hadError"] = true;
                ev["message"] = reason;
                emitEvent(ev);
                break;
            }
            case ReqKind::FetchFile: {
                if (req.raw_msg.id > 0) msg_in_flight.erase(req.raw_msg.id);
                if (req.from_poll) {
                    int64_t ts = sc::parseIsoTimestampMs(req.raw_msg.server_timestamp);
                    bool expired_404 = (status == 404 && ts > 0 && (sc::nowMs() - ts) > kFileRetentionMs);
                    completePollItem(req.poll_batch_id, req.poll_item_index, expired_404 ? 1 : -1);
                }
                break;
            }
        }
    }

    sc_status handleHttpResponse(uint64_t req_id, int status, const std::string &body) {
        auto it = in_flight_http.find(req_id);
        if (it == in_flight_http.end()) return SC_ERR_NOT_FOUND;
        PendingHttp req = std::move(it->second);
        in_flight_http.erase(it);

        /* Automatic 401 token refresh & replay for authenticated endpoints */
        if (status == 401 && req.needs_auth && !req.retried_auth) {
            req.retried_auth = true;
            auth_wait_queue.push_back(std::move(req));
            startAuthFlow(false);
            return SC_OK;
        }

        if (status <= 0) {
            handleHttpFailure(req, status, "Network request failed");
            return SC_OK;
        }

        switch (req.kind) {
            case ReqKind::RegisterChallenge: {
                if (status == 409) {
                    /* Already registered — proceed straight to login */
                    needs_registration = false;
                    PendingHttp next;
                    next.kind = ReqKind::LoginChallenge;
                    next.method = "POST";
                    next.path = "/auth/login-challenge";
                    next.needs_auth = false;
                    Json b = Json::object();
                    b["alias"] = alias;
                    next.body = b.dump();
                    next.req_id = next_req_id++;
                    outbound_queue.push_front(std::move(next));
                    return SC_OK;
                }
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Register challenge failed"));
                    return SC_OK;
                }
                Json j;
                if (!Json::parse(body, j) || !j.get("nonce")) {
                    handleHttpFailure(req, status, "Invalid register challenge response");
                    return SC_OK;
                }
                std::string nonce = j.get("nonce")->asString();
                std::string sig_b64;
                if (signAuth(SILENT_AUTH_REGISTER, nonce, sig_b64) != SC_OK) {
                    handleHttpFailure(req, status, "Failed to sign registration challenge");
                    return SC_OK;
                }
                Json b = Json::object();
                b["alias"] = alias;
                b["nonce"] = nonce;
                b["publicKey"] = encodeSc2(public_raw.data(), public_raw.size());
                b["signedNonce"] = sig_b64;
                PendingHttp next;
                next.kind = ReqKind::RegisterComplete;
                next.method = "POST";
                next.path = "/auth/register-complete";
                next.needs_auth = false;
                next.body = b.dump();
                next.req_id = next_req_id++;
                outbound_queue.push_front(std::move(next));
                return SC_OK;
            }

            case ReqKind::RegisterComplete: {
                if (status != 201 && status != 200 && status != 409) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Registration failed"));
                    return SC_OK;
                }
                needs_registration = false;
                Json b = Json::object();
                b["alias"] = alias;
                PendingHttp next;
                next.kind = ReqKind::LoginChallenge;
                next.method = "POST";
                next.path = "/auth/login-challenge";
                next.needs_auth = false;
                next.body = b.dump();
                next.req_id = next_req_id++;
                outbound_queue.push_front(std::move(next));
                return SC_OK;
            }

            case ReqKind::LoginChallenge: {
                if (status == 404) {
                    /* User doesn't exist on server yet — register automatically */
                    Json b = Json::object();
                    b["alias"] = alias;
                    PendingHttp next;
                    next.kind = ReqKind::RegisterChallenge;
                    next.method = "POST";
                    next.path = "/auth/register-challenge";
                    next.needs_auth = false;
                    next.body = b.dump();
                    next.req_id = next_req_id++;
                    outbound_queue.push_front(std::move(next));
                    return SC_OK;
                }
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Login challenge failed"));
                    return SC_OK;
                }
                Json j;
                if (!Json::parse(body, j)) {
                    handleHttpFailure(req, status, "Invalid login challenge response");
                    return SC_OK;
                }
                std::string nonce = j.get("nonce") ? j.get("nonce")->asString()
                                  : (j.get("challenge") ? j.get("challenge")->asString() : "");
                if (nonce.empty()) {
                    handleHttpFailure(req, status, "Missing login nonce");
                    return SC_OK;
                }
                std::string sig_b64;
                if (signAuth(SILENT_AUTH_LOGIN, nonce, sig_b64) != SC_OK) {
                    handleHttpFailure(req, status, "Failed to sign login challenge");
                    return SC_OK;
                }
                Json b = Json::object();
                b["alias"] = alias;
                b["nonce"] = nonce;
                b["signedChallenge"] = sig_b64;
                PendingHttp next;
                next.kind = ReqKind::LoginComplete;
                next.method = "POST";
                next.path = "/auth/login-complete";
                next.needs_auth = false;
                next.body = b.dump();
                next.req_id = next_req_id++;
                outbound_queue.push_front(std::move(next));
                return SC_OK;
            }

            case ReqKind::LoginComplete: {
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Login failed"));
                    return SC_OK;
                }
                Json j;
                if (!Json::parse(body, j) || !j.get("token")) {
                    handleHttpFailure(req, status, "Missing JWT token");
                    return SC_OK;
                }
                token = j.get("token")->asString();
                Json delta = Json::object();
                delta["op"] = "SET_TOKEN";
                delta["token"] = token;
                persistDelta(delta);

                flushAuthWaitQueue(true);
                Json ev = Json::object();
                ev["type"] = "AUTH_READY";
                ev["alias"] = alias;
                emitEvent(ev);
                return SC_OK;
            }

            case ReqKind::FetchKey: {
                key_fetch_in_flight.erase(req.peer);
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Could not fetch public key"));
                    return SC_OK;
                }
                Json j;
                if (!Json::parse(body, j) || !j.get("publicKey")) {
                    handleHttpFailure(req, status, "Invalid key response");
                    return SC_OK;
                }
                std::vector<uint8_t> pub_bytes;
                if (!decodeSc2(j.get("publicKey")->asString(), pub_bytes) ||
                    silent_public_validate(pub_bytes.data(), pub_bytes.size()) != SILENT_OK) {
                    handleHttpFailure(req, status, "Incompatible or invalid peer public key");
                    return SC_OK;
                }
                std::string fp = computeBundleFingerprint(pub_bytes);
                auto pit = peer_pins.find(req.peer);
                if (pit != peer_pins.end()) {
                    if (pit->second.fingerprint != fp) {
                        std::string msg = "Security warning: @" + req.peer +
                                          "'s public key changed. Messages were blocked.";
                        Json ev = Json::object();
                        ev["type"] = "PIN_MISMATCH";
                        ev["peer"] = req.peer;
                        ev["expected"] = pit->second.fingerprint;
                        ev["received"] = fp;
                        ev["message"] = msg;
                        emitEvent(ev);
                        handleHttpFailure(req, status, msg);
                        return SC_ERR_KEY_PIN_MISMATCH;
                    }
                } else {
                    int64_t ts = sc::nowMs();
                    peer_pins[req.peer] = PeerPin{ fp, ts };
                    Json delta = Json::object();
                    delta["op"] = "SET_PIN";
                    delta["peer"] = req.peer;
                    delta["fingerprint"] = fp;
                    delta["pinnedAt"] = ts;
                    persistDelta(delta);
                }

                peer_pub_cache[req.peer] = pub_bytes;

                auto sit = waiting_for_key_send.find(req.peer);
                if (sit != waiting_for_key_send.end()) {
                    auto list = std::move(sit->second);
                    waiting_for_key_send.erase(sit);
                    for (const auto &out : list) {
                        sealAndQueueOutgoing(out, pub_bytes);
                    }
                }
                auto rit = waiting_for_key_recv.find(req.peer);
                if (rit != waiting_for_key_recv.end()) {
                    auto list = std::move(rit->second);
                    waiting_for_key_recv.erase(rit);
                    for (const auto &d : list) {
                        processServerMessageWithKey(d.raw_msg, pub_bytes, d.from_poll,
                                                    d.poll_batch_id, d.poll_item_index);
                    }
                }
                return SC_OK;
            }

            case ReqKind::SendMessage: {
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Message upload failed"));
                    return SC_OK;
                }
                int64_t receipt_id = 0;
                int64_t receipt_ts = 0;
                Json j;
                if (Json::parse(body, j) && j.isObject()) {
                    if (auto *idv = j.get("id")) receipt_id = idv->asInt();
                    if (auto *tsv = j.get("serverTimestamp")) {
                        receipt_ts = sc::parseIsoTimestampMs(tsv->asString());
                    }
                }
                auto cit = chats.find(req.peer);
                if (cit != chats.end()) {
                    for (auto &m : cit->second) {
                        if (m.sender == "Me" && m.client_msg_id == req.client_msg_id) {
                            m.status.clear();
                            m.error.clear();
                            if (receipt_id > 0) m.order_id = receipt_id;
                            if (receipt_ts > 0) m.timestamp = receipt_ts;
                            MessageRecord copy = m;
                            sortMessages(cit->second);

                            Json delta = Json::object();
                            delta["op"] = "UPSERT_MSG";
                            delta["message"] = copy.toJson();
                            persistDelta(delta);

                            Json ev = Json::object();
                            ev["type"] = "MESSAGE_UPDATED";
                            ev["peer"] = req.peer;
                            ev["message"] = copy.toJson();
                            emitEvent(ev);

                            queueSelfSync(copy);
                            break;
                        }
                    }
                }
                return SC_OK;
            }

            case ReqKind::SendSelfSync:
                return SC_OK;

            case ReqKind::PollMessages: {
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "Sync failed"));
                    return SC_OK;
                }
                Json arr;
                if (!Json::parse(body, arr) || !arr.isArray()) {
                    handleHttpFailure(req, status, "Invalid sync response");
                    return SC_OK;
                }
                if (arr.arr.empty()) {
                    sync_in_progress = false;
                    Json ev = Json::object();
                    ev["type"] = "SYNC_STATE";
                    ev["syncing"] = false;
                    ev["lastMessageId"] = last_message_id;
                    ev["hadError"] = false;
                    emitEvent(ev);
                    if (sync_queued_again) {
                        sync_queued_again = false;
                        enqueueSync();
                    }
                    return SC_OK;
                }

                uint64_t bid = next_batch_id++;
                PollBatch batch;
                batch.batch_id = bid;
                batch.since = req.poll_since;
                batch.items.reserve(arr.arr.size());
                for (const auto &el : arr.arr) {
                    RawServerMessage rm;
                    if (parseRawServerMessage(el, rm)) {
                        batch.items.push_back(std::move(rm));
                    }
                }
                batch.states.assign(batch.items.size(), 0);
                if (batch.items.empty()) {
                    sync_in_progress = false;
                    return SC_OK;
                }
                auto items_copy = batch.items;
                active_batches[bid] = std::move(batch);
                for (size_t i = 0; i < items_copy.size(); ++i) {
                    ingestServerMessage(items_copy[i], true, bid, i);
                }
                return SC_OK;
            }

            case ReqKind::FetchFile: {
                if (status < 200 || status >= 300) {
                    handleHttpFailure(req, status, extractApiError(body, status, "File download failed"));
                    return SC_OK;
                }
                Json j;
                if (!Json::parse(body, j) || !j.get("encryptedContent")) {
                    handleHttpFailure(req, status, "Empty file download");
                    return SC_OK;
                }
                auto kit = peer_pub_cache.find(req.raw_msg.sender_alias);
                if (kit == peer_pub_cache.end()) {
                    handleHttpFailure(req, status, "Missing sender key");
                    return SC_OK;
                }
                finishDecryptAndStore(
                    req.raw_msg, kit->second, j.get("encryptedContent")->asString(),
                    req.from_poll, req.poll_batch_id, req.poll_item_index);
                return SC_OK;
            }
        }
        return SC_OK;
    }
};

/* =========================================================================
 * Internal C++ helper for sc_http_posix.cpp
 * ========================================================================= */
namespace sc {
std::string getClientServerUrl(const sc_client *client) {
    return client ? client->server_url : "";
}
} // namespace sc

/* =========================================================================
 * C ABI Implementation
 * ========================================================================= */

extern "C" {

uint32_t sc_version(void) {
    return SC_VERSION;
}

void *sc_alloc(size_t size) {
    return std::malloc(size == 0 ? 1u : size);
}

void sc_free(void *ptr) {
    std::free(ptr);
}

void sc_http_request_free(sc_http_request *req) {
    if (!req) return;
    std::free(req->method);
    std::free(req->path);
    if (req->auth_token) {
        sc::cleanse(req->auth_token, std::strlen(req->auth_token));
        std::free(req->auth_token);
    }
    std::free(req->body);
    std::memset(req, 0, sizeof(*req));
}

const char *sc_status_string(sc_status status) {
    switch (status) {
        case SC_OK:                   return "OK";
        case SC_ERR_BAD_ARG:          return "Invalid argument";
        case SC_ERR_STATE:            return "Invalid client state";
        case SC_ERR_CRYPTO:           return "Cryptographic error";
        case SC_ERR_WRONG_PASSPHRASE: return "Wrong passphrase";
        case SC_ERR_CORRUPT_VAULT:    return "Corrupt vault or WAL blob";
        case SC_ERR_KEY_PIN_MISMATCH: return "Peer public key fingerprint mismatch";
        case SC_ERR_NOT_FOUND:        return "Not found";
        case SC_ERR_AUTH_EXPIRED:     return "Authentication expired";
        case SC_ERR_STORAGE:          return "Storage error";
        case SC_ERR_NETWORK:          return "Network error";
        case SC_ERR_PARSE:            return "Parse error";
        case SC_ERR_OOM:              return "Out of memory";
    }
    return "Unknown error";
}

sc_status sc_client_create(const char *server_url, sc_client **out) {
    if (!server_url || !out) return SC_ERR_BAD_ARG;
    *out = nullptr;
    try {
        std::string url(server_url);
        while (!url.empty() && url.back() == '/') url.pop_back();
        if (url.empty()) return SC_ERR_BAD_ARG;
        auto *c = new sc_client();
        c->server_url = std::move(url);
        *out = c;
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

void sc_client_free(sc_client *client) {
    delete client;
}

sc_status sc_client_set_kdf_params(sc_client *client, const sc_kdf_params *params) {
    if (!client || !params) return SC_ERR_BAD_ARG;
    if (params->mem_kib < 64u || params->iterations < 1u || params->lanes < 1u) return SC_ERR_BAD_ARG;
    client->kdf_cfg = *params;
    return SC_OK;
}

sc_status sc_client_set_wal_compaction_threshold(sc_client *client, uint32_t threshold) {
    if (!client) return SC_ERR_BAD_ARG;
    client->wal_compaction_threshold = threshold;
    return SC_OK;
}

sc_status sc_client_set_storage(sc_client *client, const sc_storage_ops *ops) {
    if (!client) return SC_ERR_BAD_ARG;
    if (!ops) {
        client->has_storage = false;
        client->storage = sc_storage_ops{};
        return SC_OK;
    }
    client->storage = *ops;
    client->has_storage = true;
    return SC_OK;
}

sc_status sc_client_set_event_callback(sc_client *client, sc_event_cb cb, void *user_data) {
    if (!client) return SC_ERR_BAD_ARG;
    client->event_cb = cb;
    client->event_cb_data = user_data;
    return SC_OK;
}

static sc_status initUnlockedIdentity(
    sc_client *client,
    const std::string &alias,
    const std::vector<uint8_t> &secret_raw,
    const std::string &passphrase,
    bool needs_reg) {
    if (!isValidAlias(alias) || passphrase.empty()) return SC_ERR_BAD_ARG;

    silent_identity *id = nullptr;
    if (silent_identity_create(secret_raw.data(), secret_raw.size(), &id) != SILENT_OK || !id) {
        return SC_ERR_CRYPTO;
    }
    std::vector<uint8_t> pub(SILENT_MAX_PUBLIC);
    size_t pub_len = 0;
    if (silent_identity_public(id, pub.data(), pub.size(), &pub_len) != SILENT_OK) {
        silent_identity_free(id);
        return SC_ERR_CRYPTO;
    }
    pub.resize(pub_len);

    VaultHeader hdr;
    hdr.kdf_id = 1u;
    hdr.mem_kib = client->kdf_cfg.mem_kib;
    hdr.iterations = client->kdf_cfg.iterations;
    hdr.lanes = client->kdf_cfg.lanes;
    if (!sc::randomBytes(hdr.salt.data(), hdr.salt.size())) {
        silent_identity_free(id);
        return SC_ERR_CRYPTO;
    }

    std::array<uint8_t, sc::kVaultKeyLen> vkey{};
    if (!sc::deriveVaultKeyArgon2id(passphrase, hdr.salt.data(),
                                    hdr.mem_kib, hdr.iterations, hdr.lanes, vkey.data())) {
        silent_identity_free(id);
        return SC_ERR_CRYPTO;
    }

    std::array<uint8_t, sc::kMediaKeyLen> mmk{};
    if (!sc::randomBytes(mmk.data(), mmk.size())) {
        sc::cleanse(vkey.data(), vkey.size());
        silent_identity_free(id);
        return SC_ERR_CRYPTO;
    }

    client->clearSecrets();
    client->identity_handle = id;
    client->alias = alias;
    client->secret_raw = secret_raw;
    client->public_raw = std::move(pub);
    client->vault_hdr = hdr;
    client->vault_key = vkey;
    client->media_master_key = mmk;
    sc::cleanse(vkey.data(), vkey.size());
    sc::cleanse(mmk.data(), mmk.size());
    client->unlocked = true;
    client->needs_registration = needs_reg;

    return client->writeFullVaultToStorage();
}

sc_status sc_client_create_identity(sc_client *client, const char *alias, const char *passphrase) {
    if (!client || !alias || !passphrase) return SC_ERR_BAD_ARG;
    try {
        std::string norm_alias = toLowerTrim(alias);
        if (!isValidAlias(norm_alias)) return SC_ERR_BAD_ARG;

        std::vector<uint8_t> sec(SILENT_MAX_SECRET);
        size_t sec_len = 0;
        if (silent_generate(SILENT_SUITE_DEFAULT, sec.data(), sec.size(), &sec_len) != SILENT_OK) {
            sc::cleanseVector(sec);
            return SC_ERR_CRYPTO;
        }
        sec.resize(sec_len);
        sc_status rc = initUnlockedIdentity(client, norm_alias, sec, passphrase, true);
        sc::cleanseVector(sec);
        return rc;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_import_identity(
    sc_client *client,
    const char *backup_text,
    const char *override_alias,
    const char *passphrase) {
    if (!client || !backup_text || !passphrase) return SC_ERR_BAD_ARG;
    try {
        std::string text(backup_text);
        if (text.size() >= 3 &&
            static_cast<unsigned char>(text[0]) == 0xEF &&
            static_cast<unsigned char>(text[1]) == 0xBB &&
            static_cast<unsigned char>(text[2]) == 0xBF) {
            text.erase(0, 3);
        }

        std::string parsed_alias;
        if (override_alias && override_alias[0] != '\0') {
            parsed_alias = toLowerTrim(override_alias);
        } else {
            const std::string needle = "SilentChat identity:";
            size_t pos = text.find(needle);
            if (pos != std::string::npos) {
                size_t line_end = text.find_first_of("\r\n", pos);
                std::string raw = text.substr(
                    pos + needle.size(),
                    line_end == std::string::npos ? std::string::npos : line_end - (pos + needle.size()));
                parsed_alias = toLowerTrim(raw);
            }
        }
        if (!isValidAlias(parsed_alias)) return SC_ERR_PARSE;

        size_t sc2_pos = text.find("sc2:");
        if (sc2_pos == std::string::npos) return SC_ERR_PARSE;
        size_t sc2_end = sc2_pos + 4;
        while (sc2_end < text.size()) {
            unsigned char c = static_cast<unsigned char>(text[sc2_end]);
            bool ok = std::isalnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-';
            if (!ok) break;
            ++sc2_end;
        }
        std::vector<uint8_t> sec;
        if (!decodeSc2(text.substr(sc2_pos, sc2_end - sc2_pos), sec)) return SC_ERR_PARSE;

        sc_status rc = initUnlockedIdentity(client, parsed_alias, sec, passphrase, false);
        sc::cleanseVector(sec);
        return rc;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_export_identity(const sc_client *client, char **out_text) {
    if (!client || !out_text) return SC_ERR_BAD_ARG;
    *out_text = nullptr;
    if (!client->unlocked || client->secret_raw.empty()) return SC_ERR_STATE;
    try {
        std::string text = "# SilentChat identity: " + client->alias + "\n" +
                           encodeSc2(client->secret_raw.data(), client->secret_raw.size()) + "\n";
        *out_text = dupCStr(text);
        sc::cleanseString(text);
        return *out_text ? SC_OK : SC_ERR_OOM;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_export_state(const sc_client *client, uint8_t **out_blob, size_t *out_len) {
    if (!client || !out_blob || !out_len) return SC_ERR_BAD_ARG;
    *out_blob = nullptr;
    *out_len = 0;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string pt = client->serializeVaultJson();
        std::vector<uint8_t> blob;
        sc_status rc = sc::sealVaultBlob(client->vault_hdr, client->vault_key.data(), pt, blob);
        sc::cleanseString(pt);
        if (rc != SC_OK) return rc;

        uint8_t *buf = static_cast<uint8_t *>(std::malloc(blob.size()));
        if (!buf) return SC_ERR_OOM;
        std::memcpy(buf, blob.data(), blob.size());
        *out_blob = buf;
        *out_len = blob.size();
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_import_state(
    sc_client *client,
    const uint8_t *vault_blob,
    size_t vault_len,
    const char *passphrase) {
    if (!client || !vault_blob || !passphrase) return SC_ERR_BAD_ARG;
    try {
        VaultHeader hdr;
        std::array<uint8_t, sc::kVaultKeyLen> vkey{};
        std::string pt;
        sc_status rc = sc::openVaultBlob(vault_blob, vault_len, passphrase, hdr, vkey.data(), pt);
        if (rc != SC_OK) {
            sc::cleanse(vkey.data(), vkey.size());
            sc::cleanseString(pt);
            return rc;
        }

        /* Load into a temporary sc_client so failure never leaves half-mutated state */
        sc_client tmp;
        rc = tmp.loadVaultJson(pt);
        sc::cleanseString(pt);
        if (rc != SC_OK) {
            sc::cleanse(vkey.data(), vkey.size());
            return rc;
        }

        client->clearSecrets();
        client->vault_hdr = hdr;
        client->vault_key = vkey;
        sc::cleanse(vkey.data(), vkey.size());
        client->media_master_key = tmp.media_master_key;
        client->vault_base_seq = tmp.vault_base_seq;
        client->wal_seq = tmp.wal_seq;
        client->alias = std::move(tmp.alias);
        client->secret_raw = std::move(tmp.secret_raw);
        client->public_raw = std::move(tmp.public_raw);
        client->identity_handle = tmp.identity_handle;
        tmp.identity_handle = nullptr;
        client->token = std::move(tmp.token);
        client->last_message_id = tmp.last_message_id;
        client->next_local_id = tmp.next_local_id;
        client->seen_signatures = std::move(tmp.seen_signatures);
        client->peer_pins = std::move(tmp.peer_pins);
        client->unread_peers = std::move(tmp.unread_peers);
        client->chats = std::move(tmp.chats);
        client->unlocked = true;
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_replay_wal(sc_client *client, const uint8_t *wal_blob, size_t wal_len) {
    if (!client || !wal_blob) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        uint64_t seq = 0;
        std::string delta_str;
        sc_status rc = sc::openWalBlob(client->vault_key.data(), wal_blob, wal_len, seq, delta_str);
        if (rc != SC_OK) return rc;
        if (seq <= client->wal_seq) {
            sc::cleanseString(delta_str);
            return SC_OK; /* Already included in base vault or previously replayed */
        }
        Json delta;
        bool parsed = Json::parse(delta_str, delta);
        sc::cleanseString(delta_str);
        if (!parsed) return SC_ERR_CORRUPT_VAULT;
        rc = client->applyDeltaJson(delta);
        if (rc != SC_OK) return rc;
        client->wal_seq = seq;
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_unlock_from_storage(sc_client *client, const char *passphrase) {
    if (!client || !passphrase) return SC_ERR_BAD_ARG;
    if (!client->has_storage || !client->storage.read_blob) return SC_ERR_STATE;
    try {
        uint8_t *vblob = nullptr;
        size_t vlen = 0;
        int r = client->storage.read_blob("vault", &vblob, &vlen, client->storage.user_data);
        if (r == SC_ERR_NOT_FOUND) return SC_ERR_NOT_FOUND;
        if (r != 0 || !vblob) {
            std::free(vblob);
            return SC_ERR_STORAGE;
        }
        sc_status rc = sc_client_import_state(client, vblob, vlen, passphrase);
        std::free(vblob);
        if (rc != SC_OK) return rc;

        /* Replay sequential encrypted WAL records created after the base snapshot */
        uint64_t next_seq = client->vault_base_seq + 1u;
        uint32_t replayed = 0;
        while (true) {
            std::string key = "wal/" + std::to_string(next_seq);
            uint8_t *wblob = nullptr;
            size_t wlen = 0;
            int wr = client->storage.read_blob(key.c_str(), &wblob, &wlen, client->storage.user_data);
            if (wr == SC_ERR_NOT_FOUND) break;
            if (wr != 0 || !wblob) {
                std::free(wblob);
                return SC_ERR_STORAGE;
            }
            rc = sc_client_replay_wal(client, wblob, wlen);
            std::free(wblob);
            if (rc != SC_OK) return rc;
            ++next_seq;
            ++replayed;
        }

        if (replayed > 0 && client->wal_compaction_threshold > 0 &&
            replayed >= client->wal_compaction_threshold) {
            client->writeFullVaultToStorage();
        }
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_compact_vault(sc_client *client) {
    if (!client) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        return client->writeFullVaultToStorage();
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_change_passphrase(sc_client *client, const char *new_passphrase) {
    if (!client || !new_passphrase || new_passphrase[0] == '\0') return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        VaultHeader new_hdr;
        new_hdr.kdf_id = 1u;
        new_hdr.mem_kib = client->kdf_cfg.mem_kib;
        new_hdr.iterations = client->kdf_cfg.iterations;
        new_hdr.lanes = client->kdf_cfg.lanes;
        if (!sc::randomBytes(new_hdr.salt.data(), new_hdr.salt.size())) return SC_ERR_CRYPTO;

        std::array<uint8_t, sc::kVaultKeyLen> new_key{};
        if (!sc::deriveVaultKeyArgon2id(new_passphrase, new_hdr.salt.data(),
                                        new_hdr.mem_kib, new_hdr.iterations, new_hdr.lanes, new_key.data())) {
            return SC_ERR_CRYPTO;
        }
        client->vault_hdr = new_hdr;
        client->vault_key = new_key;
        sc::cleanse(new_key.data(), new_key.size());
        return client->writeFullVaultToStorage();
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_lock(sc_client *client) {
    if (!client) return SC_ERR_BAD_ARG;
    client->clearSecrets();
    return SC_OK;
}

sc_status sc_client_wipe(sc_client *client) {
    if (!client) return SC_ERR_BAD_ARG;
    client->clearSecrets();
    if (client->has_storage && client->storage.clear_all) {
        if (client->storage.clear_all(client->storage.user_data) != 0) return SC_ERR_STORAGE;
    }
    return SC_OK;
}

sc_status sc_client_authenticate(sc_client *client) {
    if (!client) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        client->startAuthFlow(client->needs_registration);
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_start_chat(sc_client *client, const char *peer) {
    if (!client || !peer) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string p = toLowerTrim(peer);
        if (!isValidAlias(p) || p == client->alias) return SC_ERR_BAD_ARG;
        if (!client->chats.count(p)) {
            client->chats[p];
            Json delta = Json::object();
            delta["op"] = "INIT_PEER";
            delta["peer"] = p;
            client->persistDelta(delta);
        }
        client->ensurePeerKey(p);
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_send_text(
    sc_client *client,
    const char *peer,
    const char *text,
    char **out_client_msg_id) {
    if (!client || !peer || !text) return SC_ERR_BAD_ARG;
    if (out_client_msg_id) *out_client_msg_id = nullptr;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string p = toLowerTrim(peer);
        if (!isValidAlias(p) || p == client->alias) return SC_ERR_BAD_ARG;

        std::string cid = sc::generateUuidV4();
        if (cid.empty()) return SC_ERR_CRYPTO;

        int64_t ts = sc::nowMs();
        auto cit = client->chats.find(p);
        if (cit != client->chats.end() && !cit->second.empty()) {
            ts = std::max(ts, cit->second.back().timestamp);
        }

        MessageRecord rec;
        rec.peer = p;
        rec.sender = "Me";
        rec.text = text;
        rec.timestamp = ts;
        rec.client_msg_id = cid;
        rec.status = "sending";
        client->upsertMessageInMemory(rec);

        /* Emit optimistic MESSAGE_ADDED */
        const MessageRecord *stored = nullptr;
        for (const auto &m : client->chats[p]) {
            if (m.sender == "Me" && m.client_msg_id == cid) { stored = &m; break; }
        }
        if (stored) {
            Json ev = Json::object();
            ev["type"] = "MESSAGE_ADDED";
            ev["peer"] = p;
            ev["message"] = stored->toJson();
            client->emitEvent(ev);
        }

        QueuedOutgoing out;
        out.peer = p;
        out.client_msg_id = cid;
        out.text = text;
        out.timestamp = ts;
        out.is_file = false;

        auto kit = client->peer_pub_cache.find(p);
        if (kit != client->peer_pub_cache.end()) {
            client->sealAndQueueOutgoing(out, kit->second);
        } else {
            client->waiting_for_key_send[p].push_back(std::move(out));
            client->ensurePeerKey(p);
        }

        if (out_client_msg_id) {
            *out_client_msg_id = dupCStr(cid);
            if (!*out_client_msg_id) return SC_ERR_OOM;
        }
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_send_file(
    sc_client *client,
    const char *peer,
    const char *file_name,
    const char *mime_type,
    const uint8_t *data,
    size_t data_len,
    char **out_client_msg_id) {
    if (!client || !peer || !file_name || (!data && data_len > 0)) return SC_ERR_BAD_ARG;
    if (out_client_msg_id) *out_client_msg_id = nullptr;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string p = toLowerTrim(peer);
        if (!isValidAlias(p) || p == client->alias) return SC_ERR_BAD_ARG;

        std::string cid = sc::generateUuidV4();
        std::string blob_id = sc::generateUuidV4();
        if (cid.empty() || blob_id.empty()) return SC_ERR_CRYPTO;

        sc_status rc = client->storeMedia(blob_id, data, data_len);
        if (rc != SC_OK) return rc;

        int64_t ts = sc::nowMs();
        auto cit = client->chats.find(p);
        if (cit != client->chats.end() && !cit->second.empty()) {
            ts = std::max(ts, cit->second.back().timestamp);
        }

        AttachmentMeta att;
        att.present = true;
        att.blob_id = blob_id;
        att.name = file_name;
        att.mime_type = (mime_type && mime_type[0] != '\0') ? mime_type : "application/octet-stream";
        att.size = data_len;

        MessageRecord rec;
        rec.peer = p;
        rec.sender = "Me";
        rec.timestamp = ts;
        rec.client_msg_id = cid;
        rec.status = "sending";
        rec.attachment = att;
        client->upsertMessageInMemory(rec);

        const MessageRecord *stored = nullptr;
        for (const auto &m : client->chats[p]) {
            if (m.sender == "Me" && m.client_msg_id == cid) { stored = &m; break; }
        }
        if (stored) {
            Json ev = Json::object();
            ev["type"] = "MESSAGE_ADDED";
            ev["peer"] = p;
            ev["message"] = stored->toJson();
            client->emitEvent(ev);
        }

        QueuedOutgoing out;
        out.peer = p;
        out.client_msg_id = cid;
        out.timestamp = ts;
        out.is_file = true;
        out.attachment = att;

        auto kit = client->peer_pub_cache.find(p);
        if (kit != client->peer_pub_cache.end()) {
            client->sealAndQueueOutgoing(out, kit->second);
        } else {
            client->waiting_for_key_send[p].push_back(std::move(out));
            client->ensurePeerKey(p);
        }

        if (out_client_msg_id) {
            *out_client_msg_id = dupCStr(cid);
            if (!*out_client_msg_id) return SC_ERR_OOM;
        }
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_retry_message(sc_client *client, const char *peer, const char *client_msg_id) {
    if (!client || !peer || !client_msg_id) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string p = toLowerTrim(peer);
        auto cit = client->chats.find(p);
        if (cit == client->chats.end()) return SC_ERR_NOT_FOUND;

        for (auto &m : cit->second) {
            if (m.sender == "Me" && m.client_msg_id == client_msg_id) {
                if (m.status != "failed") return SC_ERR_STATE;
                m.status = "sending";
                m.error.clear();

                Json ev = Json::object();
                ev["type"] = "MESSAGE_UPDATED";
                ev["peer"] = p;
                ev["message"] = m.toJson();
                client->emitEvent(ev);

                QueuedOutgoing out;
                out.peer = p;
                out.client_msg_id = m.client_msg_id;
                out.text = m.text;
                out.timestamp = m.timestamp;
                out.is_file = m.attachment.present;
                out.attachment = m.attachment;

                auto kit = client->peer_pub_cache.find(p);
                if (kit != client->peer_pub_cache.end()) {
                    client->sealAndQueueOutgoing(out, kit->second);
                } else {
                    client->waiting_for_key_send[p].push_back(std::move(out));
                    client->ensurePeerKey(p);
                }
                return SC_OK;
            }
        }
        return SC_ERR_NOT_FOUND;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_sync(sc_client *client) {
    if (!client) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        client->enqueueSync();
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_mark_read(sc_client *client, const char *peer) {
    if (!client || !peer) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string p = toLowerTrim(peer);
        if (client->unread_peers.erase(p) > 0) {
            Json delta = Json::object();
            delta["op"] = "MARK_READ";
            delta["peer"] = p;
            client->persistDelta(delta);

            Json ev = Json::object();
            ev["type"] = "UNREAD_CHANGED";
            ev["peer"] = p;
            ev["unread"] = false;
            client->emitEvent(ev);
        }
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_reset_peer_pin(sc_client *client, const char *peer) {
    if (!client) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        Json delta = Json::object();
        delta["op"] = "DEL_PIN";
        if (peer && peer[0] != '\0') {
            std::string p = toLowerTrim(peer);
            client->peer_pins.erase(p);
            client->peer_pub_cache.erase(p);
            delta["peer"] = p;
        } else {
            client->peer_pins.clear();
            client->peer_pub_cache.clear();
            delta["peer"] = "";
        }
        return client->persistDelta(delta);
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_next_http_request(sc_client *client, sc_http_request *out_req) {
    if (!client || !out_req) return SC_ERR_BAD_ARG;
    std::memset(out_req, 0, sizeof(*out_req));
    try {
        if (client->outbound_queue.empty()) return SC_ERR_NOT_FOUND;
        PendingHttp req = std::move(client->outbound_queue.front());
        client->outbound_queue.pop_front();

        out_req->req_id = req.req_id;
        out_req->method = dupCStr(req.method);
        out_req->path = dupCStr(req.path);
        if (req.needs_auth && !client->token.empty()) {
            out_req->auth_token = dupCStr(client->token);
        }
        if (!req.body.empty()) {
            out_req->body = dupCStr(req.body);
            out_req->body_len = req.body.size();
        }
        if (!out_req->method || !out_req->path ||
            (req.needs_auth && !client->token.empty() && !out_req->auth_token) ||
            (!req.body.empty() && !out_req->body)) {
            sc_http_request_free(out_req);
            return SC_ERR_OOM;
        }
        client->in_flight_http[req.req_id] = std::move(req);
        return SC_OK;
    } catch (...) {
        sc_http_request_free(out_req);
        return SC_ERR_OOM;
    }
}

sc_status sc_client_feed_http_response(
    sc_client *client,
    uint64_t req_id,
    int status_code,
    const uint8_t *body,
    size_t body_len) {
    if (!client) return SC_ERR_BAD_ARG;
    try {
        std::string b;
        if (body && body_len > 0) b.assign(reinterpret_cast<const char *>(body), body_len);
        return client->handleHttpResponse(req_id, status_code, b);
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_feed_ws_frame(sc_client *client, const char *frame_json, size_t frame_len) {
    if (!client || !frame_json) return SC_ERR_BAD_ARG;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        Json j;
        if (!Json::parse(frame_json, frame_len, j) || !j.isObject()) return SC_ERR_PARSE;
        if (j.has("cmd")) return SC_OK; /* Server command ACK */

        std::string type = j.get("type") ? j.get("type")->asString() : "";
        if (type == "online_status") {
            std::string user = j.get("user") ? j.get("user")->asString() : "";
            std::string status = j.get("status") ? j.get("status")->asString() : "";
            if (!user.empty()) {
                client->online_status[user] = status;
                Json ev = Json::object();
                ev["type"] = "PRESENCE_CHANGED";
                ev["peer"] = user;
                ev["status"] = status;
                client->emitEvent(ev);
            }
            return SC_OK;
        }

        RawServerMessage raw;
        if (sc_client::parseRawServerMessage(j, raw)) {
            client->ingestServerMessage(raw, false, 0, 0);
        }
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_get_ws_url(const sc_client *client, char **out_url) {
    if (!client || !out_url) return SC_ERR_BAD_ARG;
    *out_url = nullptr;
    if (!client->unlocked || client->token.empty()) return SC_ERR_STATE;
    try {
        std::string base = client->server_url;
        if (base.compare(0, 8, "https://") == 0) {
            base = "wss://" + base.substr(8);
        } else if (base.compare(0, 7, "http://") == 0) {
            base = "ws://" + base.substr(7);
        }
        std::string full = base + "/ws?token=" + client->token;
        *out_url = dupCStr(full);
        return *out_url ? SC_OK : SC_ERR_OOM;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_get_status_json(const sc_client *client, char **out_json) {
    if (!client || !out_json) return SC_ERR_BAD_ARG;
    *out_json = nullptr;
    try {
        Json j = Json::object();
        j["unlocked"] = client->unlocked;
        j["alias"] = client->alias;
        if (!client->public_raw.empty()) {
            j["publicKey"] = encodeSc2(client->public_raw.data(), client->public_raw.size());
        }
        j["hasToken"] = !client->token.empty();
        j["lastMessageId"] = client->last_message_id;
        j["unreadCount"] = static_cast<int64_t>(client->unread_peers.size());
        j["pendingHttpCount"] = static_cast<int64_t>(client->outbound_queue.size());
        j["walSeq"] = static_cast<int64_t>(client->wal_seq);
        j["vaultBaseSeq"] = static_cast<int64_t>(client->vault_base_seq);
        *out_json = dupCStr(j.dump());
        return *out_json ? SC_OK : SC_ERR_OOM;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_list_chats_json(const sc_client *client, char **out_json) {
    if (!client || !out_json) return SC_ERR_BAD_ARG;
    *out_json = nullptr;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        struct ChatRow {
            std::string peer;
            bool unread;
            int64_t last_ts;
            const MessageRecord *last_msg;
        };
        std::vector<ChatRow> rows;
        rows.reserve(client->chats.size());
        for (const auto &kv : client->chats) {
            const MessageRecord *last = kv.second.empty() ? nullptr : &kv.second.back();
            rows.push_back(ChatRow{
                kv.first,
                client->unread_peers.count(kv.first) > 0,
                last ? last->timestamp : 0,
                last
            });
        }
        std::sort(rows.begin(), rows.end(), [](const ChatRow &a, const ChatRow &b) {
            if (a.unread != b.unread) return a.unread > b.unread;
            if (a.last_ts != b.last_ts) return a.last_ts > b.last_ts;
            return a.peer < b.peer;
        });

        Json arr = Json::array();
        for (const auto &r : rows) {
            Json item = Json::object();
            item["peer"] = r.peer;
            item["unread"] = r.unread;
            if (r.last_msg) item["lastMessage"] = r.last_msg->toJson();
            auto oit = client->online_status.find(r.peer);
            item["onlineStatus"] = (oit != client->online_status.end()) ? oit->second : "OFFLINE";
            auto pit = client->peer_pins.find(r.peer);
            if (pit != client->peer_pins.end()) item["pinnedFingerprint"] = pit->second.fingerprint;
            arr.push(std::move(item));
        }
        *out_json = dupCStr(arr.dump());
        return *out_json ? SC_OK : SC_ERR_OOM;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_get_messages_json(
    const sc_client *client,
    const char *peer,
    int64_t before_timestamp,
    int64_t before_local_id,
    uint32_t limit,
    char **out_json) {
    if (!client || !peer || !out_json) return SC_ERR_BAD_ARG;
    *out_json = nullptr;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::string p = toLowerTrim(peer);
        Json arr = Json::array();
        auto cit = client->chats.find(p);
        if (cit != client->chats.end()) {
            const auto &list = cit->second;
            std::vector<const MessageRecord *> filtered;
            for (const auto &m : list) {
                if (before_timestamp > 0) {
                    if (m.timestamp > before_timestamp) continue;
                    if (m.timestamp == before_timestamp && before_local_id > 0 && m.local_id >= before_local_id) {
                        continue;
                    }
                    if (m.timestamp == before_timestamp && before_local_id <= 0) continue;
                }
                filtered.push_back(&m);
            }
            size_t take = (limit == 0 || filtered.size() <= limit) ? filtered.size() : static_cast<size_t>(limit);
            size_t start = filtered.size() - take;
            for (size_t i = start; i < filtered.size(); ++i) {
                arr.push(filtered[i]->toJson());
            }
        }
        *out_json = dupCStr(arr.dump());
        return *out_json ? SC_OK : SC_ERR_OOM;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_read_media(
    const sc_client *client,
    const char *blob_id,
    uint8_t **out_data,
    size_t *out_len) {
    if (!client || !blob_id || !out_data || !out_len) return SC_ERR_BAD_ARG;
    *out_data = nullptr;
    *out_len = 0;
    if (!client->unlocked) return SC_ERR_STATE;
    try {
        std::vector<uint8_t> raw;
        sc_status rc = client->loadMedia(blob_id, raw);
        if (rc != SC_OK) return rc;
        uint8_t *buf = static_cast<uint8_t *>(std::malloc(raw.empty() ? 1u : raw.size()));
        if (!buf) {
            sc::cleanseVector(raw);
            return SC_ERR_OOM;
        }
        if (!raw.empty()) std::memcpy(buf, raw.data(), raw.size());
        *out_data = buf;
        *out_len = raw.size();
        sc::cleanseVector(raw);
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_poll_event(sc_client *client, char **out_event_json) {
    if (!client || !out_event_json) return SC_ERR_BAD_ARG;
    *out_event_json = nullptr;
    try {
        if (client->event_queue.empty()) return SC_ERR_NOT_FOUND;
        std::string ev = std::move(client->event_queue.front());
        client->event_queue.pop_front();
        *out_event_json = dupCStr(ev);
        return *out_event_json ? SC_OK : SC_ERR_OOM;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

} // extern "C"
