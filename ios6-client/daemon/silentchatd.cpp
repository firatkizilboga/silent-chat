/*
 * silentchatd — Zero-knowledge RTC sleep-wake notifier for jailbroken iOS 6.
 *
 * Reads ONLY { serverUrl, token, lastMessageId } from daemon_state.json
 * (never touches your passphrase, private keys, or message plaintext).
 *
 * Cycle:
 *   1. Acquire short IOKit power assertion (PreventUserIdleSystemSleep)
 *   2. Run one fast OpenSSL 3.5 TLS 1.3 GET /messages?since=<id>&limit=1&timeout_seconds=0
 *   3. If a newer message ID exists: post Darwin notification + native iOS 6 lock-screen notice
 *   4. Schedule next hardware RTC wake (60s when active, 180s when idle) via IOPMSchedulePowerEvent
 *   5. Release power assertion so the iPod drops cleanly back into deep sleep
 */

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <netdb.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#endif

namespace {

volatile sig_atomic_t g_stop = 0;

void handleSignal(int) {
    g_stop = 1;
}

struct DaemonState {
    std::string server_url;
    std::string token;
    int64_t last_message_id = 0;
};

std::string extractJsonString(const std::string &json, const std::string &key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return "";
    pos += needle.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    if (pos >= json.size() || json[pos] != ':') return "";
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    if (pos >= json.size() || json[pos] != '"') return "";
    ++pos;
    std::string out;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) ++pos;
        out.push_back(json[pos++]);
    }
    return out;
}

int64_t extractJsonInt(const std::string &json, const std::string &key) {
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

bool readDaemonState(const std::string &path, DaemonState &out) {
    std::ifstream f(path);
    if (!f) return false;
    std::stringstream ss;
    ss << f.rdbuf();
    std::string raw = ss.str();
    out.server_url = extractJsonString(raw, "serverUrl");
    out.token = extractJsonString(raw, "token");
    out.last_message_id = extractJsonInt(raw, "lastMessageId");
    return !out.server_url.empty() && !out.token.empty();
}

struct ParsedUrl {
    bool https = false;
    std::string host;
    std::string port;
    std::string base_path;
};

bool parseUrl(const std::string &url, ParsedUrl &out) {
    size_t pos = 0;
    if (url.compare(0, 8, "https://") == 0) {
        out.https = true;
        out.port = "443";
        pos = 8;
    } else if (url.compare(0, 7, "http://") == 0) {
        out.https = false;
        out.port = "80";
        pos = 7;
    } else {
        return false;
    }
    size_t slash = url.find('/', pos);
    std::string auth = (slash == std::string::npos) ? url.substr(pos) : url.substr(pos, slash - pos);
    out.base_path = (slash == std::string::npos) ? "" : url.substr(slash);
    while (!out.base_path.empty() && out.base_path.back() == '/') out.base_path.pop_back();
    size_t colon = auth.rfind(':');
    if (colon != std::string::npos) {
        out.host = auth.substr(0, colon);
        out.port = auth.substr(colon + 1);
    } else {
        out.host = auth;
    }
    return !out.host.empty();
}

/* Returns highest message ID > since if new message found, 0 if none, -1 on network/auth error. */
int64_t checkForNewMessage(const DaemonState &st, int64_t since_id, const std::string &ca_path) {
    ParsedUrl u;
    if (!parseUrl(st.server_url, u)) return -1;

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (::getaddrinfo(u.host.c_str(), u.port.c_str(), &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        struct timeval tv{ 8, 0 };
        ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(s, ai->ai_addr, ai->ai_addrlen) == 0) { fd = s; break; }
        ::close(s);
    }
    ::freeaddrinfo(res);
    if (fd < 0) return -1;

    SSL_CTX *ctx = nullptr;
    SSL *ssl = nullptr;
    auto cleanup = [&]() {
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
        if (ctx) SSL_CTX_free(ctx);
        if (fd >= 0) ::close(fd);
    };

    if (u.https) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { cleanup(); return -1; }
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        if (!ca_path.empty()) {
            if (SSL_CTX_load_verify_locations(ctx, ca_path.c_str(), nullptr) != 1) {
                cleanup(); return -1;
            }
        } else {
            SSL_CTX_set_default_verify_paths(ctx);
        }
        ssl = SSL_new(ctx);
        if (!ssl) { cleanup(); return -1; }
        SSL_set_tlsext_host_name(ssl, u.host.c_str());
        SSL_set1_host(ssl, u.host.c_str());
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) != 1) { ERR_clear_error(); cleanup(); return -1; }
    }

    std::string req = "GET " + u.base_path + "/messages?since=" + std::to_string(since_id) +
                      "&limit=1&timeout_seconds=0 HTTP/1.1\r\n"
                      "Host: " + u.host + "\r\n"
                      "Authorization: Bearer " + st.token + "\r\n"
                      "User-Agent: silentchatd/1.0\r\n"
                      "Connection: close\r\n\r\n";

    size_t sent = 0;
    while (sent < req.size()) {
        int n = ssl ? SSL_write(ssl, req.data() + sent, static_cast<int>(req.size() - sent))
                    : static_cast<int>(::send(fd, req.data() + sent, req.size() - sent, 0));
        if (n <= 0) { cleanup(); return -1; }
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[4096];
    while (true) {
        int n = ssl ? SSL_read(ssl, buf, sizeof(buf))
                    : static_cast<int>(::recv(fd, buf, sizeof(buf), 0));
        if (n > 0) raw.append(buf, static_cast<size_t>(n));
        else break;
    }
    cleanup();

    size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return -1;
    int http_code = 0;
    size_t sp = raw.find(' ');
    if (sp != std::string::npos) http_code = std::atoi(raw.c_str() + sp + 1);
    if (http_code != 200) return -1;

    std::string body = raw.substr(hdr_end + 4);
    int64_t found_id = extractJsonInt(body, "id");
    return (found_id > since_id) ? found_id : 0;
}

#ifdef __APPLE__
using IOPMAssertionCreateFn = int (*)(CFStringRef, uint32_t, CFStringRef, uint32_t *);
using IOPMAssertionReleaseFn = int (*)(uint32_t);
using IOPMSchedulePowerEventFn = int (*)(CFDateRef, CFStringRef, CFStringRef);

struct IOKitPower {
    void *handle = nullptr;
    IOPMAssertionCreateFn create_fn = nullptr;
    IOPMAssertionReleaseFn release_fn = nullptr;
    IOPMSchedulePowerEventFn schedule_fn = nullptr;

    IOKitPower() {
        handle = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
        if (handle) {
            create_fn = reinterpret_cast<IOPMAssertionCreateFn>(dlsym(handle, "IOPMAssertionCreateWithName"));
            release_fn = reinterpret_cast<IOPMAssertionReleaseFn>(dlsym(handle, "IOPMAssertionRelease"));
            schedule_fn = reinterpret_cast<IOPMSchedulePowerEventFn>(dlsym(handle, "IOPMSchedulePowerEvent"));
        }
    }

    uint32_t holdAssertion() {
        uint32_t aid = 0;
        if (create_fn) {
            create_fn(CFSTR("PreventUserIdleSystemSleep"), 255u, CFSTR("silentchatd poll"), &aid);
        }
        return aid;
    }

    void releaseAssertion(uint32_t aid) {
        if (release_fn && aid != 0) release_fn(aid);
    }

    void scheduleRtcWakeInSeconds(int seconds) {
        if (!schedule_fn) return;
        CFDateRef wake_date = CFDateCreate(kCFAllocatorDefault, CFAbsoluteTimeGetCurrent() + seconds);
        if (wake_date) {
            schedule_fn(wake_date, CFSTR("com.silentchat.daemon"), CFSTR("wake"));
            CFRelease(wake_date);
        }
    }
};

void postNativeIos6Notification() {
    /* 1. Notify SilentChat.app (fires UILocalNotification if suspended or syncs if foreground) */
    CFNotificationCenterPostNotification(
        CFNotificationCenterGetDarwinNotifyCenter(),
        CFSTR("com.silentchat.newmessage"),
        NULL, NULL, true);

    /* 2. Also display a native system lock-screen notice if app was completely closed */
    using CFUserNotifFn = int (*)(double, unsigned long, CFURLRef, CFURLRef, CFURLRef,
                                  CFStringRef, CFStringRef, CFStringRef);
    static auto fn = reinterpret_cast<CFUserNotifFn>(
        dlsym(RTLD_DEFAULT, "CFUserNotificationDisplayNotice"));
    if (fn) {
        fn(5.0, 0, NULL, NULL, NULL,
           CFSTR("silentchat"),
           CFSTR("New encrypted message"),
           CFSTR("OK"));
    }
}
#endif

} // namespace

int main(int argc, char **argv) {
    std::string state_path = "/var/mobile/Documents/silentchat/daemon_state.json";
    std::string ca_path = "/Applications/SilentChat.app/cacert.pem";
    int active_interval_sec = 60;
    int idle_interval_sec = 180;
    bool run_once = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--state") == 0 && i + 1 < argc) state_path = argv[++i];
        else if (std::strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca_path = argv[++i];
        else if (std::strcmp(argv[i], "--active") == 0 && i + 1 < argc) active_interval_sec = std::atoi(argv[++i]);
        else if (std::strcmp(argv[i], "--idle") == 0 && i + 1 < argc) idle_interval_sec = std::atoi(argv[++i]);
        else if (std::strcmp(argv[i], "--once") == 0) run_once = true;
    }

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

#ifdef __APPLE__
    IOKitPower power;
#endif

    int64_t last_notified_id = 0;
    time_t last_activity = std::time(nullptr);

    while (!g_stop) {
#ifdef __APPLE__
        uint32_t assertion = power.holdAssertion();
#endif
        DaemonState st;
        if (readDaemonState(state_path, st)) {
            int64_t effective_since = (st.last_message_id > last_notified_id)
                                    ? st.last_message_id : last_notified_id;
            int64_t new_id = checkForNewMessage(st, effective_since, ca_path);
            if (new_id > effective_since) {
                last_notified_id = new_id;
                last_activity = std::time(nullptr);
                std::printf("silentchatd: new encrypted message detected (id=%lld)\n",
                            static_cast<long long>(new_id));
                std::fflush(stdout);
#ifdef __APPLE__
                postNativeIos6Notification();
#endif
            }
        }

        if (run_once) {
#ifdef __APPLE__
            power.releaseAssertion(assertion);
#endif
            break;
        }

        time_t now = std::time(nullptr);
        int sleep_sec = (now - last_activity < 15 * 60) ? active_interval_sec : idle_interval_sec;
#ifdef __APPLE__
        power.scheduleRtcWakeInSeconds(sleep_sec);
        power.releaseAssertion(assertion);
#endif
        for (int s = 0; s < sleep_sec && !g_stop; ++s) {
            ::sleep(1);
        }
    }
    return 0;
}
