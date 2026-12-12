#ifndef __EMSCRIPTEN__

#include "silent_client.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

namespace {

/* =========================================================================
 * Built-in Atomic POSIX Blob Storage
 * ========================================================================= */
struct FsStorage {
    std::string root;
};

bool isSafeBlobKey(const char *key) {
    if (!key || key[0] == '\0') return false;
    for (const char *p = key; *p; ++p) {
        unsigned char c = static_cast<unsigned char>(*p);
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/';
        if (!ok) return false;
    }
    std::string s(key);
    if (s[0] == '/' || s.find("..") != std::string::npos || s.find("//") != std::string::npos) {
        return false;
    }
    return true;
}

bool ensureDirRecursive(const std::string &path) {
    if (path.empty()) return false;
    size_t pos = 0;
    if (path[0] == '/') pos = 1;
    while (pos <= path.size()) {
        size_t slash = path.find('/', pos);
        std::string sub = (slash == std::string::npos) ? path : path.substr(0, slash);
        if (!sub.empty()) {
            if (::mkdir(sub.c_str(), 0700) != 0 && errno != EEXIST) {
                return false;
            }
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return true;
}

std::string blobPath(const FsStorage *fs, const char *key) {
    return fs->root + "/" + std::string(key) + ".bin";
}

int fsWriteBlob(const char *key, const uint8_t *data, size_t len, void *user_data) {
    auto *fs = static_cast<FsStorage *>(user_data);
    if (!fs || !isSafeBlobKey(key) || (!data && len > 0)) return -1;

    std::string dst = blobPath(fs, key);
    size_t slash = dst.rfind('/');
    if (slash != std::string::npos) {
        if (!ensureDirRecursive(dst.substr(0, slash))) return -1;
    }

    std::string tmp = dst + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;

    size_t off = 0;
    while (off < len) {
        ssize_t n = ::write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(tmp.c_str());
            return -1;
        }
        off += static_cast<size_t>(n);
    }

    if (::fsync(fd) != 0) {
        ::close(fd);
        ::unlink(tmp.c_str());
        return -1;
    }
    if (::close(fd) != 0) {
        ::unlink(tmp.c_str());
        return -1;
    }
    if (::rename(tmp.c_str(), dst.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return -1;
    }
    return 0;
}

int fsReadBlob(const char *key, uint8_t **out_data, size_t *out_len, void *user_data) {
    auto *fs = static_cast<FsStorage *>(user_data);
    if (!fs || !out_data || !out_len || !isSafeBlobKey(key)) return -1;
    *out_data = nullptr;
    *out_len = 0;

    std::string path = blobPath(fs, key);
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return (errno == ENOENT) ? SC_ERR_NOT_FOUND : -1;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return -1;
    }
    size_t total = static_cast<size_t>(st.st_size);
    uint8_t *buf = static_cast<uint8_t *>(std::malloc(total == 0 ? 1u : total));
    if (!buf) {
        ::close(fd);
        return -1;
    }

    size_t off = 0;
    while (off < total) {
        ssize_t n = ::read(fd, buf + off, total - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::free(buf);
            ::close(fd);
            return -1;
        }
        if (n == 0) break;
        off += static_cast<size_t>(n);
    }
    ::close(fd);
    *out_data = buf;
    *out_len = off;
    return 0;
}

int fsDeleteBlob(const char *key, void *user_data) {
    auto *fs = static_cast<FsStorage *>(user_data);
    if (!fs || !isSafeBlobKey(key)) return -1;
    std::string path = blobPath(fs, key);
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) return -1;
    return 0;
}

bool removeChildrenRecursive(const std::string &dir_path) {
    DIR *dir = ::opendir(dir_path.c_str());
    if (!dir) return errno == ENOENT;
    bool ok = true;
    while (struct dirent *ent = ::readdir(dir)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::string child = dir_path + "/" + ent->d_name;
        struct stat st{};
        if (::lstat(child.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            if (!removeChildrenRecursive(child)) ok = false;
            if (::rmdir(child.c_str()) != 0 && errno != ENOENT) ok = false;
        } else {
            if (::unlink(child.c_str()) != 0 && errno != ENOENT) ok = false;
        }
    }
    ::closedir(dir);
    return ok;
}

int fsClearAll(void *user_data) {
    auto *fs = static_cast<FsStorage *>(user_data);
    if (!fs) return -1;
    return removeChildrenRecursive(fs->root) ? 0 : -1;
}

/* =========================================================================
 * Built-in Native OpenSSL 3.5 HTTP/1.1 + TLS 1.3 Client
 * ========================================================================= */
struct ParsedUrl {
    bool https = false;
    std::string host;
    std::string port;
    std::string base_path;
};

bool parseServerUrl(const std::string &url, ParsedUrl &out) {
    size_t pos = 0;
    if (url.compare(0, 8, "https://") == 0) {
        out.https = true;
        pos = 8;
        out.port = "443";
    } else if (url.compare(0, 7, "http://") == 0) {
        out.https = false;
        pos = 7;
        out.port = "80";
    } else {
        return false;
    }

    size_t slash = url.find('/', pos);
    std::string authority = (slash == std::string::npos) ? url.substr(pos) : url.substr(pos, slash - pos);
    out.base_path = (slash == std::string::npos) ? "" : url.substr(slash);
    while (!out.base_path.empty() && out.base_path.back() == '/') out.base_path.pop_back();

    if (authority.empty()) return false;
    if (authority[0] == '[') {
        size_t close = authority.find(']');
        if (close == std::string::npos) return false;
        out.host = authority.substr(1, close - 1);
        if (close + 1 < authority.size() && authority[close + 1] == ':') {
            out.port = authority.substr(close + 2);
        }
    } else {
        size_t colon = authority.rfind(':');
        if (colon != std::string::npos) {
            out.host = authority.substr(0, colon);
            out.port = authority.substr(colon + 1);
        } else {
            out.host = authority;
        }
    }
    return !out.host.empty() && !out.port.empty();
}

int connectTcp(const std::string &host, const std::string &port, int timeout_ms) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
        return -1;
    }

    int sock = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv{};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            sock = fd;
            break;
        }
        ::close(fd);
    }
    ::freeaddrinfo(res);
    return sock;
}

bool decodeChunked(const std::string &in, std::string &out) {
    out.clear();
    size_t pos = 0;
    while (pos < in.size()) {
        size_t crlf = in.find("\r\n", pos);
        if (crlf == std::string::npos) return false;
        std::string size_str = in.substr(pos, crlf - pos);
        size_t semi = size_str.find(';');
        if (semi != std::string::npos) size_str.resize(semi);
        char *ep = nullptr;
        unsigned long chunk_len = std::strtoul(size_str.c_str(), &ep, 16);
        if (!ep || ep == size_str.c_str()) return false;
        pos = crlf + 2;
        if (chunk_len == 0) return true;
        if (pos + chunk_len + 2 > in.size()) return false;
        out.append(in, pos, chunk_len);
        pos += chunk_len + 2;
    }
    return false;
}

int executeHttpOnce(
    const ParsedUrl &url,
    const sc_http_request &req,
    const char *ca_bundle_path,
    int timeout_ms,
    std::string &out_body) {
    out_body.clear();
    int fd = connectTcp(url.host, url.port, timeout_ms > 0 ? timeout_ms : 15000);
    if (fd < 0) return 0;

    SSL_CTX *ssl_ctx = nullptr;
    SSL *ssl = nullptr;
    auto cleanup = [&]() {
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
        if (ssl_ctx) SSL_CTX_free(ssl_ctx);
        if (fd >= 0) ::close(fd);
    };

    if (url.https) {
        ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx) { cleanup(); return 0; }
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, nullptr);
        if (ca_bundle_path && ca_bundle_path[0] != '\0') {
            if (SSL_CTX_load_verify_locations(ssl_ctx, ca_bundle_path, nullptr) != 1) {
                ERR_clear_error();
                cleanup();
                return 0;
            }
        } else {
            SSL_CTX_set_default_verify_paths(ssl_ctx);
        }
        ssl = SSL_new(ssl_ctx);
        if (!ssl) { cleanup(); return 0; }
        SSL_set_tlsext_host_name(ssl, url.host.c_str());
        SSL_set1_host(ssl, url.host.c_str());
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) != 1) {
            ERR_clear_error();
            cleanup();
            return 0;
        }
    }

    std::string full_path = url.base_path + (req.path ? req.path : "/");
    std::string wire;
    wire.reserve(512 + req.body_len);
    wire += (req.method ? req.method : "GET");
    wire += " " + full_path + " HTTP/1.1\r\n";
    wire += "Host: " + url.host;
    if ((url.https && url.port != "443") || (!url.https && url.port != "80")) {
        wire += ":" + url.port;
    }
    wire += "\r\nUser-Agent: libsilentclient/1.0\r\n";
    wire += "Accept: application/json\r\n";
    wire += "Connection: close\r\n";
    if (req.auth_token && req.auth_token[0] != '\0') {
        wire += "Authorization: Bearer ";
        wire += req.auth_token;
        wire += "\r\n";
    }
    if (req.body && req.body_len > 0) {
        wire += "Content-Type: application/json\r\n";
        wire += "Content-Length: " + std::to_string(req.body_len) + "\r\n";
    }
    wire += "\r\n";
    if (req.body && req.body_len > 0) {
        wire.append(req.body, req.body_len);
    }

    size_t sent = 0;
    while (sent < wire.size()) {
        int n = ssl ? SSL_write(ssl, wire.data() + sent, static_cast<int>(wire.size() - sent))
                    : static_cast<int>(::send(fd, wire.data() + sent, wire.size() - sent, 0));
        if (n <= 0) {
            ERR_clear_error();
            cleanup();
            return 0;
        }
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[8192];
    while (true) {
        int n = ssl ? SSL_read(ssl, buf, sizeof(buf))
                    : static_cast<int>(::recv(fd, buf, sizeof(buf), 0));
        if (n > 0) {
            raw.append(buf, static_cast<size_t>(n));
        } else if (n == 0) {
            break;
        } else {
            if (!ssl && errno == EINTR) continue;
            break;
        }
    }
    cleanup();

    size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return 0;

    std::string hdrs = raw.substr(0, hdr_end);
    std::string body = raw.substr(hdr_end + 4);

    int status_code = 0;
    size_t sp = hdrs.find(' ');
    if (sp != std::string::npos) {
        status_code = std::atoi(hdrs.c_str() + sp + 1);
    }

    std::string lower_hdrs = hdrs;
    for (char &c : lower_hdrs) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (lower_hdrs.find("transfer-encoding: chunked") != std::string::npos) {
        if (!decodeChunked(body, out_body)) return 0;
    } else {
        out_body = std::move(body);
    }
    return status_code;
}

} // namespace

/* Forward declaration to read server_url cleanly via status/helper or friend.
 * Rather than poking into private internals, we expose an internal C++ getter in sc_client.cpp?
 * Even simpler: keep sc_client_get_server_url_internal() as a small hidden C++ symbol! */
namespace sc {
std::string getClientServerUrl(const sc_client *client);
}

extern "C" {

sc_status sc_fs_storage_create(const char *data_dir, sc_storage_ops *out_ops) {
    if (!data_dir || data_dir[0] == '\0' || !out_ops) return SC_ERR_BAD_ARG;
    std::memset(out_ops, 0, sizeof(*out_ops));
    try {
        std::string root(data_dir);
        while (root.size() > 1 && root.back() == '/') root.pop_back();
        if (!ensureDirRecursive(root)) return SC_ERR_STORAGE;
        auto *fs = new FsStorage{ std::move(root) };
        out_ops->user_data = fs;
        out_ops->write_blob = fsWriteBlob;
        out_ops->read_blob = fsReadBlob;
        out_ops->delete_blob = fsDeleteBlob;
        out_ops->clear_all = fsClearAll;
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

void sc_fs_storage_destroy(sc_storage_ops *ops) {
    if (!ops) return;
    delete static_cast<FsStorage *>(ops->user_data);
    std::memset(ops, 0, sizeof(*ops));
}

sc_status sc_http_execute_native(
    const char *server_url,
    const sc_http_request *req,
    const char *ca_bundle_path,
    int timeout_ms,
    int *out_status_code,
    uint8_t **out_body,
    size_t *out_body_len) {
    if (!server_url || !req || !out_status_code || !out_body || !out_body_len) return SC_ERR_BAD_ARG;
    *out_status_code = 0;
    *out_body = nullptr;
    *out_body_len = 0;
    try {
        ParsedUrl parsed;
        if (!parseServerUrl(server_url, parsed)) return SC_ERR_BAD_ARG;
        std::string body;
        int status = executeHttpOnce(parsed, *req, ca_bundle_path, timeout_ms, body);
        *out_status_code = status;
        if (!body.empty()) {
            uint8_t *buf = static_cast<uint8_t *>(std::malloc(body.size()));
            if (!buf) return SC_ERR_OOM;
            std::memcpy(buf, body.data(), body.size());
            *out_body = buf;
            *out_body_len = body.size();
        }
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

sc_status sc_client_pump_http_native(
    sc_client *client,
    const char *ca_bundle_path,
    int timeout_ms,
    int *out_processed) {
    if (!client) return SC_ERR_BAD_ARG;
    if (out_processed) *out_processed = 0;
    try {
        ParsedUrl parsed;
        if (!parseServerUrl(sc::getClientServerUrl(client), parsed)) return SC_ERR_BAD_ARG;

        int processed = 0;
        while (true) {
            sc_http_request req{};
            sc_status rc = sc_client_next_http_request(client, &req);
            if (rc == SC_ERR_NOT_FOUND) break;
            if (rc != SC_OK) return rc;

            std::string body;
            int status = executeHttpOnce(parsed, req, ca_bundle_path, timeout_ms, body);
            sc_status feed_rc = sc_client_feed_http_response(
                client, req.req_id, status,
                body.empty() ? nullptr : reinterpret_cast<const uint8_t *>(body.data()),
                body.size());
            sc_http_request_free(&req);
            ++processed;
            if (feed_rc != SC_OK && feed_rc != SC_ERR_KEY_PIN_MISMATCH) {
                if (out_processed) *out_processed = processed;
                return feed_rc;
            }
        }
        if (out_processed) *out_processed = processed;
        return SC_OK;
    } catch (...) {
        return SC_ERR_OOM;
    }
}

} // extern "C"

#endif /* !__EMSCRIPTEN__ */
