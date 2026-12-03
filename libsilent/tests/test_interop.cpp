/*
 * Compiled C++17 Bidirectional Native <-> WASM Interoperability Test Driver.
 * Usage: test_interop <path-to-interop.mjs> <path-to-silent.mjs>
 *
 * Tests:
 *  - Deterministic seed->public derivation parity between Native (64-bit) and WASM (32-bit)
 *    for BOTH Suite 1 (ML-DSA-65) and Suite 2 (SLH-DSA-SHA2-128f).
 *  - Bidirectional seal/open for ALL 4 suite pairs: S1<->S1, S2<->S2, S1<->S2, S2<->S1,
 *    with both 0-byte and binary payloads.
 *  - Bidirectional auth_sign / auth_verify (register & login + purpose mismatch rejection).
 *  - Tamper rejection on WASM-produced envelopes opened in Native.
 */
#include "silent.h"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "INTEROP FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

std::string b64Encode(const std::vector<uint8_t> &in) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2u) / 3u) * 4u);
    size_t i = 0;
    while (i + 3u <= in.size()) {
        uint32_t v = (uint32_t(in[i]) << 16) | (uint32_t(in[i + 1]) << 8) | uint32_t(in[i + 2]);
        out.push_back(kTab[(v >> 18) & 63u]);
        out.push_back(kTab[(v >> 12) & 63u]);
        out.push_back(kTab[(v >> 6) & 63u]);
        out.push_back(kTab[v & 63u]);
        i += 3u;
    }
    if (i < in.size()) {
        uint32_t v = uint32_t(in[i]) << 16;
        if (i + 1u < in.size()) v |= uint32_t(in[i + 1]) << 8;
        out.push_back(kTab[(v >> 18) & 63u]);
        out.push_back(kTab[(v >> 12) & 63u]);
        out.push_back((i + 1u < in.size()) ? kTab[(v >> 6) & 63u] : '=');
        out.push_back('=');
    }
    return out;
}

std::vector<uint8_t> b64Decode(const std::string &s) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : s) {
        if (c == '=') break;
        int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | uint32_t(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFFu));
        }
    }
    return out;
}

std::string jsonGetStr(const std::string &json, const std::string &key) {
    std::string needle = "\"" + key + "\":\"";
    size_t pos = json.find(needle);
    CHECK(pos != std::string::npos);
    pos += needle.size();
    size_t end = json.find('"', pos);
    CHECK(end != std::string::npos);
    return json.substr(pos, end - pos);
}

int jsonGetInt(const std::string &json, const std::string &key) {
    std::string needle = "\"" + key + "\":";
    size_t pos = json.find(needle);
    CHECK(pos != std::string::npos);
    pos += needle.size();
    return std::atoi(json.c_str() + pos);
}

std::string callNode(const std::string &scriptPath, const std::string &wasmUrl,
                     const std::string &jsonInput) {
    int in_pipe[2];
    int out_pipe[2];
    CHECK(pipe(in_pipe) == 0);
    CHECK(pipe(out_pipe) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        const char *argv[] = {"node", scriptPath.c_str(), wasmUrl.c_str(), nullptr};
        execvp("node", const_cast<char *const *>(argv));
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);

    size_t written = 0;
    while (written < jsonInput.size()) {
        ssize_t n = write(in_pipe[1], jsonInput.data() + written, jsonInput.size() - written);
        CHECK(n > 0);
        written += static_cast<size_t>(n);
    }
    close(in_pipe[1]);

    std::string output;
    char buf[4096];
    ssize_t n;
    while ((n = read(out_pipe[0], buf, sizeof(buf))) > 0) {
        output.append(buf, static_cast<size_t>(n));
    }
    close(out_pipe[0]);

    int wstatus = 0;
    CHECK(waitpid(pid, &wstatus, 0) == pid);
    if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        std::fprintf(stderr, "Node interop helper failed (status=%d)\n", wstatus);
        std::exit(1);
    }
    return output;
}

struct NativeId {
    uint8_t suite = 0;
    silent_suite_info info{};
    std::vector<uint8_t> secret;
    std::vector<uint8_t> pub;
    silent_identity *handle = nullptr;

    ~NativeId() { silent_identity_free(handle); }
};

void initNative(NativeId &n, uint8_t suite) {
    n.suite = suite;
    CHECK(silent_get_suite_info(suite, &n.info) == SILENT_OK);
    n.secret.resize(n.info.secret_len);
    size_t slen = 0;
    CHECK(silent_generate(suite, n.secret.data(), n.secret.size(), &slen) == SILENT_OK);
    CHECK(slen == n.info.secret_len);
    CHECK(silent_identity_create(n.secret.data(), n.secret.size(), &n.handle) == SILENT_OK);
    n.pub.resize(n.info.public_len);
    size_t plen = 0;
    CHECK(silent_identity_public(n.handle, n.pub.data(), n.pub.size(), &plen) == SILENT_OK);
    CHECK(plen == n.info.public_len);
}

void testSuitePair(const std::string &scriptPath, const std::string &wasmUrl,
                   uint8_t nativeSuite, uint8_t wasmSuite,
                   const std::vector<uint8_t> &payload) {
    NativeId nat;
    initNative(nat, nativeSuite);

    /* 1. Verify WASM derives byte-identical public bundle from Native secret */
    std::string derivResp = callNode(scriptPath, wasmUrl,
        "{\"op\":\"derive\",\"secret\":\"" + b64Encode(nat.secret) + "\"}");
    CHECK(b64Decode(jsonGetStr(derivResp, "public")) == nat.pub);
    CHECK(jsonGetInt(derivResp, "suite") == static_cast<int>(nativeSuite));

    /* 2. Generate WASM peer identity and verify Native derives byte-identical public bundle */
    std::string genResp = callNode(scriptPath, wasmUrl,
        "{\"op\":\"generate\",\"suite\":" + std::to_string(wasmSuite) + "}");
    std::vector<uint8_t> wasmSecret = b64Decode(jsonGetStr(genResp, "secret"));
    std::vector<uint8_t> wasmPub = b64Decode(jsonGetStr(genResp, "public"));
    CHECK(silent_public_validate(wasmPub.data(), wasmPub.size()) == SILENT_OK);

    silent_identity *reimp = nullptr;
    CHECK(silent_identity_create(wasmSecret.data(), wasmSecret.size(), &reimp) == SILENT_OK);
    std::vector<uint8_t> reimpPub(SILENT_MAX_PUBLIC);
    size_t reimpLen = 0;
    CHECK(silent_identity_public(reimp, reimpPub.data(), reimpPub.size(), &reimpLen) == SILENT_OK);
    reimpPub.resize(reimpLen);
    CHECK(reimpPub == wasmPub);
    silent_identity_free(reimp);

    /* 3. Native seals -> WASM opens & replies -> Native opens */
    std::vector<uint8_t> env(nat.info.overhead + payload.size());
    size_t envLen = 0;
    CHECK(silent_seal(nat.handle, wasmPub.data(), wasmPub.size(), 1,
                      payload.empty() ? nullptr : payload.data(), payload.size(),
                      env.data(), env.size(), &envLen) == SILENT_OK);
    CHECK(envLen == env.size());

    std::string replyResp = callNode(scriptPath, wasmUrl,
        "{\"op\":\"open_and_reply\","
        "\"peer_secret\":\"" + b64Encode(wasmSecret) + "\","
        "\"sender_public\":\"" + b64Encode(nat.pub) + "\","
        "\"wire\":\"" + b64Encode(env) + "\","
        "\"open_context\":1,\"reply_context\":2}");

    std::vector<uint8_t> wasmOpened = b64Decode(jsonGetStr(replyResp, "opened"));
    CHECK(wasmOpened == payload);

    std::vector<uint8_t> wasmWire = b64Decode(jsonGetStr(replyResp, "wire"));
    silent_suite_info wasmInfo{};
    CHECK(silent_get_suite_info(wasmSuite, &wasmInfo) == SILENT_OK);
    CHECK(wasmWire.size() == wasmInfo.overhead + payload.size());

    std::vector<uint8_t> natOpened(payload.size());
    size_t natOpenedLen = 999u;
    CHECK(silent_open(nat.handle, wasmPub.data(), wasmPub.size(), 2,
                      wasmWire.data(), wasmWire.size(),
                      payload.empty() ? nullptr : natOpened.data(), natOpened.size(),
                      &natOpenedLen) == SILENT_OK);
    CHECK(natOpenedLen == payload.size());
    if (!payload.empty()) {
        CHECK(natOpened == payload);
    }

    /* 4. Tamper WASM-produced envelope and confirm Native rejects with AUTH_FAILED */
    if (!payload.empty()) {
        std::vector<uint8_t> tampered = wasmWire;
        tampered[wasmInfo.sig_len + 10u] ^= 0x01u;
        std::vector<uint8_t> out(payload.size(), 0xA5u);
        size_t olen = 99u;
        CHECK(silent_open(nat.handle, wasmPub.data(), wasmPub.size(), 2,
                          tampered.data(), tampered.size(),
                          out.data(), out.size(), &olen) == SILENT_ERR_AUTH_FAILED);
        CHECK(olen == 0u);
        for (uint8_t b : out) CHECK(b == 0u);
    }

    /* 5. Bidirectional auth sign/verify across Native <-> WASM */
    const std::vector<uint8_t> alias = {'a', 'l', 'i', 'c', 'e', '_', 'v', '2'};
    const std::vector<uint8_t> nonce = {'n', 'o', 'n', 'c', 'e', '-', '4', '2'};

    /* Native auth_sign -> WASM auth_verify */
    std::vector<uint8_t> natSig(nat.info.sig_len);
    size_t natSigLen = 0;
    CHECK(silent_auth_sign(nat.handle, SILENT_AUTH_REGISTER,
                           alias.data(), alias.size(), nonce.data(), nonce.size(),
                           natSig.data(), natSig.size(), &natSigLen) == SILENT_OK);
    std::string vOk = callNode(scriptPath, wasmUrl,
        "{\"op\":\"auth_verify\",\"public\":\"" + b64Encode(nat.pub) + "\","
        "\"alias\":\"" + b64Encode(alias) + "\",\"nonce\":\"" + b64Encode(nonce) + "\","
        "\"sig\":\"" + b64Encode(natSig) + "\",\"purpose\":1}");
    CHECK(jsonGetInt(vOk, "status") == SILENT_OK);

    /* Purpose mismatch rejected in WASM */
    std::string vBad = callNode(scriptPath, wasmUrl,
        "{\"op\":\"auth_verify\",\"public\":\"" + b64Encode(nat.pub) + "\","
        "\"alias\":\"" + b64Encode(alias) + "\",\"nonce\":\"" + b64Encode(nonce) + "\","
        "\"sig\":\"" + b64Encode(natSig) + "\",\"purpose\":2}");
    CHECK(jsonGetInt(vBad, "status") == SILENT_ERR_AUTH_FAILED);

    /* WASM auth_sign -> Native auth_verify */
    std::string sResp = callNode(scriptPath, wasmUrl,
        "{\"op\":\"auth_sign\",\"secret\":\"" + b64Encode(wasmSecret) + "\","
        "\"alias\":\"" + b64Encode(alias) + "\",\"nonce\":\"" + b64Encode(nonce) + "\","
        "\"purpose\":2}");
    std::vector<uint8_t> wasmSig = b64Decode(jsonGetStr(sResp, "sig"));
    CHECK(silent_auth_verify(wasmPub.data(), wasmPub.size(), SILENT_AUTH_LOGIN,
                             alias.data(), alias.size(), nonce.data(), nonce.size(),
                             wasmSig.data(), wasmSig.size()) == SILENT_OK);
    CHECK(silent_auth_verify(wasmPub.data(), wasmPub.size(), SILENT_AUTH_REGISTER,
                             alias.data(), alias.size(), nonce.data(), nonce.size(),
                             wasmSig.data(), wasmSig.size()) == SILENT_ERR_AUTH_FAILED);
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 3) {
        std::fprintf(stderr, "Usage: %s <interop.mjs> <silent.mjs>\n", argv[0]);
        return 2;
    }
    std::string scriptPath = argv[1];
    std::string wasmPath = argv[2];
    std::string wasmUrl = (wasmPath.rfind("file://", 0) == 0) ? wasmPath : ("file://" + wasmPath);

    std::vector<uint8_t> binaryPayload;
    for (int i = 0; i < 256; ++i) binaryPayload.push_back(static_cast<uint8_t>(i));
    const char extra[] = "\0silent-v2-hybrid";
    binaryPayload.insert(binaryPayload.end(), extra, extra + sizeof(extra));

    std::vector<uint8_t> emptyPayload;

    std::printf("Running Native <-> WASM bidirectional interop tests...\n");
    for (uint8_t ns : {uint8_t(SILENT_SUITE_HYBRID_MLDSA), uint8_t(SILENT_SUITE_HYBRID_SLHDSA)}) {
        for (uint8_t ws : {uint8_t(SILENT_SUITE_HYBRID_MLDSA), uint8_t(SILENT_SUITE_HYBRID_SLHDSA)}) {
            std::printf("  Native Suite %u <-> WASM Suite %u (binary + 0-byte + auth)...\n",
                        unsigned(ns), unsigned(ws));
            testSuitePair(scriptPath, wasmUrl, ns, ws, binaryPayload);
            testSuitePair(scriptPath, wasmUrl, ns, ws, emptyPayload);
        }
    }

    std::printf("ALL Native <-> WASM interoperability checks PASSED (S1<->S1, S1<->S2, S2<->S1, S2<->S2, 0B, auth).\n");
    return 0;
}
