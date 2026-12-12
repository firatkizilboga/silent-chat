#include "sc_ios_bridge.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

struct sc_ios_bridge {
    std::mutex mu;
    std::string server_url;
    std::string data_dir;
    std::string ca_bundle_path;
    sc_storage_ops storage{};
    bool has_storage = false;
    sc_client *client = nullptr;
    int poll_interval_sec = 0;
};

namespace {

constexpr int kDefaultTimeoutMs = 20000;

bool fileExists(const std::string &path) {
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0;
}

bool writeFileAtomic(const std::string &path, const std::string &data) {
    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n <= 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        off += static_cast<size_t>(n);
    }
    ::fsync(fd);
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

std::string jsonEscape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c >= 0x20) out.push_back(static_cast<char>(c));
    }
    return out;
}

/* Extract simple top-level field from status JSON or WS URL without duplicating JSON parser. */
std::string extractTokenFromWsUrl(const sc_client *client) {
    char *ws_url = nullptr;
    if (sc_client_get_ws_url(client, &ws_url) != SC_OK || !ws_url) return "";
    std::string u(ws_url);
    sc_free(ws_url);
    size_t pos = u.find("token=");
    if (pos == std::string::npos) return "";
    return u.substr(pos + 6);
}

int64_t extractIntField(const std::string &json, const std::string &key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return 0;
    pos += needle.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    if (pos >= json.size() || json[pos] != ':') return 0;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    return std::atoll(json.c_str() + pos);
}

void writeDaemonStateLocked(sc_ios_bridge *b) {
    if (!b || !b->client || b->data_dir.empty()) return;
    char *status_raw = nullptr;
    if (sc_client_get_status_json(b->client, &status_raw) != SC_OK || !status_raw) return;
    std::string status(status_raw);
    sc_free(status_raw);

    std::string tok = extractTokenFromWsUrl(b->client);
    if (tok.empty()) return;
    int64_t wm = extractIntField(status, "lastMessageId");

    std::string out = "{\"serverUrl\":\"" + jsonEscape(b->server_url) +
                      "\",\"token\":\"" + jsonEscape(tok) +
                      "\",\"lastMessageId\":" + std::to_string(wm) +
                      ",\"pollIntervalSec\":" + std::to_string(b->poll_interval_sec) + "}\n";
    writeFileAtomic(b->data_dir + "/daemon_state.json", out);
}

} // namespace

extern "C" {

sc_status sc_ios_bridge_create(
    const char *server_url,
    const char *data_dir,
    const char *ca_bundle_path,
    sc_ios_bridge **out) {
    if (!server_url || !data_dir || !out) return SC_ERR_BAD_ARG;
    *out = nullptr;
    try {
        auto *b = new sc_ios_bridge();
        b->server_url = server_url;
        b->data_dir = data_dir;
        if (ca_bundle_path) b->ca_bundle_path = ca_bundle_path;

        sc_status rc = sc_fs_storage_create(data_dir, &b->storage);
        if (rc != SC_OK) { delete b; return rc; }
        b->has_storage = true;

        rc = sc_client_create(server_url, &b->client);
        if (rc != SC_OK) {
            sc_fs_storage_destroy(&b->storage);
            delete b;
            return rc;
        }
        /* Tuned for iPod touch 4G (A4 800 MHz, 256 MB RAM): 16 MiB, 3 iters (~0.6s unlock) */
        sc_kdf_params kdf{ 16384u, 3u, 1u };
        sc_client_set_kdf_params(b->client, &kdf);
        sc_client_set_wal_compaction_threshold(b->client, 32u);
        sc_client_set_storage(b->client, &b->storage);

        *out = b;
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

void sc_ios_bridge_destroy(sc_ios_bridge *bridge) {
    if (!bridge) return;
    {
        std::lock_guard<std::mutex> lk(bridge->mu);
        if (bridge->client) {
            sc_client_free(bridge->client);
            bridge->client = nullptr;
        }
        if (bridge->has_storage) {
            sc_fs_storage_destroy(&bridge->storage);
            bridge->has_storage = false;
        }
    }
    delete bridge;
}

int sc_ios_bridge_has_vault(const sc_ios_bridge *bridge) {
    if (!bridge) return 0;
    return fileExists(bridge->data_dir + "/vault.bin") ? 1 : 0;
}

sc_status sc_ios_bridge_unlock(sc_ios_bridge *bridge, const char *passphrase) {
    if (!bridge || !passphrase) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    sc_status rc = sc_client_unlock_from_storage(bridge->client, passphrase);
    if (rc == SC_OK) writeDaemonStateLocked(bridge);
    return rc;
}

sc_status sc_ios_bridge_create_identity(sc_ios_bridge *bridge, const char *alias, const char *passphrase) {
    if (!bridge || !alias || !passphrase) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_create_identity(bridge->client, alias, passphrase);
}

sc_status sc_ios_bridge_import_identity(sc_ios_bridge *bridge, const char *backup, const char *passphrase) {
    if (!bridge || !backup || !passphrase) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_import_identity(bridge->client, backup, nullptr, passphrase);
}

sc_status sc_ios_bridge_export_identity(sc_ios_bridge *bridge, char **out_text) {
    if (!bridge || !out_text) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_export_identity(bridge->client, out_text);
}

sc_status sc_ios_bridge_lock(sc_ios_bridge *bridge) {
    if (!bridge) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_lock(bridge->client);
}

sc_status sc_ios_bridge_wipe(sc_ios_bridge *bridge) {
    if (!bridge) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    ::unlink((bridge->data_dir + "/daemon_state.json").c_str());
    return sc_client_wipe(bridge->client);
}

sc_status sc_ios_bridge_pump_http(sc_ios_bridge *bridge) {
    if (!bridge) return SC_ERR_BAD_ARG;
    while (true) {
        sc_http_request req{};
        std::string url;
        std::string ca;
        {
            std::lock_guard<std::mutex> lk(bridge->mu);
            if (!bridge->client) return SC_ERR_STATE;
            sc_status rc = sc_client_next_http_request(bridge->client, &req);
            if (rc == SC_ERR_NOT_FOUND) {
                writeDaemonStateLocked(bridge);
                return SC_OK;
            }
            if (rc != SC_OK) return rc;
            url = bridge->server_url;
            ca = bridge->ca_bundle_path;
        }

        /* Blocking TCP + OpenSSL 3.5 TLS 1.3 runs WITHOUT holding bridge->mu */
        int status_code = 0;
        uint8_t *body = nullptr;
        size_t body_len = 0;
        sc_status exec_rc = sc_http_execute_native(
            url.c_str(), &req, ca.empty() ? nullptr : ca.c_str(),
            kDefaultTimeoutMs, &status_code, &body, &body_len);
        if (exec_rc != SC_OK) {
            status_code = 0;
            body = nullptr;
            body_len = 0;
        }

        sc_status feed_rc = SC_OK;
        {
            std::lock_guard<std::mutex> lk(bridge->mu);
            if (bridge->client) {
                feed_rc = sc_client_feed_http_response(bridge->client, req.req_id, status_code, body, body_len);
                writeDaemonStateLocked(bridge);
            }
        }
        sc_free(body);
        sc_http_request_free(&req);
        if (feed_rc != SC_OK && feed_rc != SC_ERR_KEY_PIN_MISMATCH) {
            return feed_rc;
        }
    }
}

sc_status sc_ios_bridge_authenticate_and_pump(sc_ios_bridge *bridge) {
    if (!bridge) return SC_ERR_BAD_ARG;
    {
        std::lock_guard<std::mutex> lk(bridge->mu);
        sc_status rc = sc_client_authenticate(bridge->client);
        if (rc != SC_OK) return rc;
    }
    return sc_ios_bridge_pump_http(bridge);
}

sc_status sc_ios_bridge_sync_and_pump(sc_ios_bridge *bridge) {
    if (!bridge) return SC_ERR_BAD_ARG;
    {
        std::lock_guard<std::mutex> lk(bridge->mu);
        sc_status rc = sc_client_sync(bridge->client);
        if (rc != SC_OK) return rc;
    }
    return sc_ios_bridge_pump_http(bridge);
}

sc_status sc_ios_bridge_start_chat_and_pump(sc_ios_bridge *bridge, const char *peer) {
    if (!bridge || !peer) return SC_ERR_BAD_ARG;
    {
        std::lock_guard<std::mutex> lk(bridge->mu);
        sc_status rc = sc_client_start_chat(bridge->client, peer);
        if (rc != SC_OK) return rc;
    }
    return sc_ios_bridge_pump_http(bridge);
}

sc_status sc_ios_bridge_queue_send_text(sc_ios_bridge *bridge, const char *peer, const char *text, char **out_cid) {
    if (!bridge || !peer || !text) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_send_text(bridge->client, peer, text, out_cid);
}

sc_status sc_ios_bridge_queue_send_file(
    sc_ios_bridge *bridge,
    const char *peer,
    const char *file_name,
    const char *mime_type,
    const uint8_t *data,
    size_t data_len,
    char **out_cid) {
    if (!bridge || !peer || !file_name) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_send_file(bridge->client, peer, file_name, mime_type, data, data_len, out_cid);
}

sc_status sc_ios_bridge_queue_retry(sc_ios_bridge *bridge, const char *peer, const char *cid) {
    if (!bridge || !peer || !cid) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_retry_message(bridge->client, peer, cid);
}

sc_status sc_ios_bridge_send_text_and_pump(sc_ios_bridge *bridge, const char *peer, const char *text, char **out_cid) {
    sc_status rc = sc_ios_bridge_queue_send_text(bridge, peer, text, out_cid);
    if (rc != SC_OK) return rc;
    return sc_ios_bridge_pump_http(bridge);
}

sc_status sc_ios_bridge_send_file_and_pump(
    sc_ios_bridge *bridge,
    const char *peer,
    const char *file_name,
    const char *mime_type,
    const uint8_t *data,
    size_t data_len,
    char **out_cid) {
    sc_status rc = sc_ios_bridge_queue_send_file(bridge, peer, file_name, mime_type, data, data_len, out_cid);
    if (rc != SC_OK) return rc;
    return sc_ios_bridge_pump_http(bridge);
}

sc_status sc_ios_bridge_retry_and_pump(sc_ios_bridge *bridge, const char *peer, const char *cid) {
    sc_status rc = sc_ios_bridge_queue_retry(bridge, peer, cid);
    if (rc != SC_OK) return rc;
    return sc_ios_bridge_pump_http(bridge);
}

sc_status sc_ios_bridge_mark_read(sc_ios_bridge *bridge, const char *peer) {
    if (!bridge || !peer) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_mark_read(bridge->client, peer);
}

sc_status sc_ios_bridge_reset_pin(sc_ios_bridge *bridge, const char *peer) {
    if (!bridge) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_reset_peer_pin(bridge->client, peer);
}

sc_status sc_ios_bridge_status_json(sc_ios_bridge *bridge, char **out_json) {
    if (!bridge || !out_json) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_get_status_json(bridge->client, out_json);
}

sc_status sc_ios_bridge_chats_json(sc_ios_bridge *bridge, char **out_json) {
    if (!bridge || !out_json) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_list_chats_json(bridge->client, out_json);
}

sc_status sc_ios_bridge_messages_json(
    sc_ios_bridge *bridge,
    const char *peer,
    int64_t before_ts,
    int64_t before_id,
    uint32_t limit,
    char **out_json) {
    if (!bridge || !peer || !out_json) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_get_messages_json(bridge->client, peer, before_ts, before_id, limit, out_json);
}

sc_status sc_ios_bridge_read_media(
    sc_ios_bridge *bridge,
    const char *blob_id,
    uint8_t **out_data,
    size_t *out_len) {
    if (!bridge || !blob_id || !out_data || !out_len) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_read_media(bridge->client, blob_id, out_data, out_len);
}

sc_status sc_ios_bridge_poll_event(sc_ios_bridge *bridge, char **out_event_json) {
    if (!bridge || !out_event_json) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    return sc_client_poll_event(bridge->client, out_event_json);
}

sc_status sc_ios_bridge_write_daemon_state(sc_ios_bridge *bridge) {
    if (!bridge) return SC_ERR_BAD_ARG;
    std::lock_guard<std::mutex> lk(bridge->mu);
    writeDaemonStateLocked(bridge);
    return SC_OK;
}

sc_status sc_ios_bridge_set_poll_interval(sc_ios_bridge *bridge, int seconds) {
    if (!bridge) return SC_ERR_BAD_ARG;
    if (seconds < 1) seconds = 1;
    if (seconds > 3600) seconds = 3600;
    std::lock_guard<std::mutex> lk(bridge->mu);
    bridge->poll_interval_sec = seconds;
    writeDaemonStateLocked(bridge);
    return SC_OK;
}

} // extern "C"
