#include "sc_ios_bridge.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::exit(1); \
    } \
} while (0)

int main() {
    std::string dir = "/tmp/sc_ios_bridge_test_" + std::to_string(::getpid());
    sc_ios_bridge *b = nullptr;
    CHECK(sc_ios_bridge_create("https://silentchat-api.firatkizilboga.com", dir.c_str(), nullptr, &b) == SC_OK);
    CHECK(sc_ios_bridge_has_vault(b) == 0);

    CHECK(sc_ios_bridge_create_identity(b, "ipod4", "my-strong-pass") == SC_OK);
    CHECK(sc_ios_bridge_has_vault(b) == 1);

    char *backup = nullptr;
    CHECK(sc_ios_bridge_export_identity(b, &backup) == SC_OK);
    CHECK(std::string(backup).find("# SilentChat identity: ipod4\nsc2:") == 0);
    sc_free(backup);

    /* Lock & unlock from vault */
    CHECK(sc_ios_bridge_lock(b) == SC_OK);
    CHECK(sc_ios_bridge_unlock(b, "wrong") == SC_ERR_WRONG_PASSPHRASE);
    CHECK(sc_ios_bridge_unlock(b, "my-strong-pass") == SC_OK);

    char *status = nullptr;
    CHECK(sc_ios_bridge_status_json(b, &status) == SC_OK);
    CHECK(std::string(status).find("\"alias\":\"ipod4\"") != std::string::npos);
    sc_free(status);

    /* Wipe removes vault cleanly */
    CHECK(sc_ios_bridge_wipe(b) == SC_OK);
    CHECK(sc_ios_bridge_has_vault(b) == 0);

    sc_ios_bridge_destroy(b);
    ::rmdir(dir.c_str());
    std::printf("IOS6 BRIDGE TEST PASSED!\n");
    return 0;
}
