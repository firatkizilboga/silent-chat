# libsilent

A transport-independent, crypto-agile post-quantum cryptography library implemented as a pure ISO C99 core (`src/silent_core.c`, zero heap allocation, zero OpenSSL headers) paired with a C++17 OpenSSL 3.5+ backend (`src/silent.cpp`) and a stable C ABI (`include/silent.h`).

An application creates an opaque `silent_identity*` handle from a self-describing secret seed, passes a validated recipient public key bundle, an application-defined message context, and arbitrary plaintext bytes. `libsilent` returns an authenticated, encrypted envelope suitable for an HTTPS relay. The recipient verifies and decrypts it locally using the expected sender's public key bundle and message context.

## Cryptographic Suites (v2)

Every secret and public bundle begins with a 1-byte `suite_id`, making keys self-describing. Both suites share the same hybrid KEM (`ML-KEM-768 + X25519`), enabling cross-suite envelopes between Suite 1 and Suite 2 peers.

| Suite | Constant | Hybrid KEM | Signature | Secret | Public | KEM CT | Sig | Overhead |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **1** | `SILENT_SUITE_HYBRID_MLDSA` | ML-KEM-768 + X25519 | ML-DSA-65 (FIPS 204) | 129 B | 3,169 B | 1,120 B | 3,309 B | 4,461 B |
| **2** *(default)* | `SILENT_SUITE_HYBRID_SLHDSA` | ML-KEM-768 + X25519 | SLH-DSA-SHA2-128f (FIPS 205) | 145 B | 1,249 B | 1,120 B | 17,088 B | 18,240 B |

- **Suite 1 layout**:
  - `secret = [0x01 | mlkem768_seed(64) | x25519_priv(32) | mldsa65_seed(32)]`
  - `public = [0x01 | mlkem768_pk(1184) | x25519_pk(32)   | mldsa65_pk(1952)]`
- **Suite 2 layout (`SILENT_SUITE_DEFAULT = 2`)**:
  - `secret = [0x02 | mlkem768_seed(64) | x25519_priv(32) | slhdsa_seed(48)]`
  - `public = [0x02 | mlkem768_pk(1184) | x25519_pk(32)   | slhdsa_pk(32)]`
- **Upper bounds**: `SILENT_MAX_SECRET = 145`, `SILENT_MAX_PUBLIC = 3169`, `SILENT_MAX_SIGNATURE = 17088`, `SILENT_MAX_OVERHEAD = 18240`, `SILENT_MAX_PLAINTEXT = 64 MiB`.

SilentChat encodes public and secret bundles as `sc2:` followed by standard Base64.

## Build and Integrate

Install CMake, a C99/C++17 compiler, and OpenSSL 3.5 or later with the default provider. From the repository root:

```sh
cmake -S libsilent -B libsilent/build -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build libsilent/build
cmake --install libsilent/build --prefix "$PWD/libsilent/build/install"
```

Include `silent.h` and link against `silent`. For a static library, omit `-DBUILD_SHARED_LIBS=ON` and link the consumer against `OpenSSL::Crypto`.

All API functions return a `silent_status` code (`SILENT_OK = 0` on success; negative codes on argument, overlap, buffer-size, suite, key, authentication, decryption, crypto, or allocation failures).

```cpp
silent_suite_info info{};
silent_get_suite_info(SILENT_SUITE_DEFAULT, &info);

std::vector<uint8_t> secret(info.secret_len);
size_t secret_len = 0;
if (silent_generate(SILENT_SUITE_DEFAULT, secret.data(), secret.size(), &secret_len) != SILENT_OK)
    throw std::runtime_error("generate failed");

silent_identity *id = nullptr;
if (silent_identity_create(secret.data(), secret_len, &id) != SILENT_OK)
    throw std::runtime_error("identity_create failed");

std::vector<uint8_t> envelope(info.overhead + message.size());
size_t env_len = 0;
if (silent_seal(id, recipient_pub.data(), recipient_pub.size(), /*context=*/1,
                message.data(), message.size(),
                envelope.data(), envelope.size(), &env_len) != SILENT_OK)
    throw std::runtime_error("seal failed");

// On receipt: validate peer public bundle and query sender suite overhead.
silent_suite_info sender_info{};
silent_get_suite_info(sender_pub[0], &sender_info);
size_t pt_len = env_len - sender_info.overhead;
std::vector<uint8_t> output(pt_len);
size_t out_len = 0;
if (silent_open(recipient_id, sender_pub.data(), sender_pub.size(), /*context=*/1,
                envelope.data(), env_len,
                output.empty() ? nullptr : output.data(), output.size(), &out_len) != SILENT_OK)
    throw std::runtime_error("open failed");

silent_identity_free(id);
```

Safety guarantees of the C ABI:
- **Opaque identity caching**: `silent_identity` caches expanded OpenSSL `EVP_PKEY` handles and the derived public bundle; `silent_identity_free` cleanses all secret material.
- **0-byte plaintext**: `msg_len == 0` is supported even with `msg == NULL` on `silent_seal` and `out == NULL, out_cap == 0` on `silent_open`.
- **Overlap & bounds checks**: overlapping input/output buffers are rejected with `SILENT_ERR_OVERLAP` before modifying memory; plaintext lengths above `SILENT_MAX_PLAINTEXT` (64 MiB) are rejected so 32-bit WebAssembly `size_t` arithmetic cannot overflow.
- **Failure cleansing**: on any failure after validation, both `silent_seal` and `silent_open` cleanse `out` via `OPENSSL_cleanse` and clear the OpenSSL error queue.

## SilentChat v2 Construction & Wire Format

1. **Hybrid KEM (`ML-KEM-768 + X25519`)**:
   - Encapsulation runs `ML-KEM-768` encapsulation to `recipient_mlkem_pk` (`ct_pq[1088]`, `ss_pq[32]`) and generates a fresh ephemeral `X25519` keypair (`ct_ec[32]`, `ss_ec[32]`). Low-order Curve25519 points and all-zero `X25519` shared secrets are rejected.
   - `kem_ct = ct_pq || ct_ec` (1,120 bytes).
2. **Key Derivation Combiner (`HKDF-SHA-512`)**:
   - `ikm  = ss_pq(32) || ss_ec(32)` (64 bytes)
   - `salt = "SilentChat/v2/salt"` (18 bytes)
   - `info = "SilentChat/v2/kdf\0" (18B) || sender_suite(1) || context(1) || kem_ct(1120) || recipient_pub || sender_pub`
   - `aead_key(32) = HKDF-SHA-512(salt, ikm, info)`
3. **Authenticated Encryption (`AES-256-GCM` with AAD)**:
   - `magic = {'S', 'C', 0x02, sender_suite}` (4 bytes), `iv` = 12 random bytes.
   - `aad   = "SilentChat/v2/aad\0" (18B) || magic(4) || context(1) || kem_ct(1120) || sender_pub || recipient_pub`
4. **Wire Envelope**:
   - `envelope = signature(sig_len) || body`
   - `body     = magic(4) || kem_ct(1120) || iv(12) || ciphertext(len) || tag(16)`
   - SilentChat Base64-encodes `signature` and `body` into the `signature` and `encryptedMessage` fields. Context `1` = `TEXT`, `2` = `FILE`, `3` = `SELF_SYNC`.
5. **Envelope Signature Transcript (Verify-then-Decrypt)**:
   - `digest = SHA-512("SilentChat/v2/envelope\0" || sender_suite(1) || context(1) || sender_pub || recipient_pub || body)`
   - Signed and verified using pure `ML-DSA-65` (Suite 1) or `SLH-DSA-SHA2-128f` (Suite 2) with FIPS 204/205 native context string `OSSL_SIGNATURE_PARAM_CONTEXT_STRING = "SilentChat/v2/envelope"`.
   - Recipients verify `magic` and the signature before decapsulating or decrypting.
6. **Authentication Challenge Transcript (`silent_auth_sign` / `silent_auth_verify`)**:
   - `purpose`: `SILENT_AUTH_REGISTER = 1` or `SILENT_AUTH_LOGIN = 2` (other values rejected).
   - `alias`: non-empty, `<= 64` bytes; `nonce`: non-empty, `<= 1024` bytes.
   - `digest = SHA-512("SilentChat/v2/auth\0" || suite_id(1) || purpose(1) || uint32_be(alias_len) || alias || public_bundle || uint32_be(nonce_len) || nonce)`
   - Signed and verified with `OSSL_SIGNATURE_PARAM_CONTEXT_STRING = "SilentChat/v2/auth"`.
   - `silent_auth_verify` validates the full `public_bundle` (`ML-KEM-768`, `X25519` non-low-order, and signature public key) **before** checking the signature.
   - The Python FastAPI backend delegates all `sc2:` verification directly to `libsilent.so` via `backend/app/services/silent_lib.py` (`ctypes`), eliminating any duplicate Python PQC logic.

## Builds and Verification

The web client ships an Emscripten WebAssembly module built from the same C99/C++17 sources. To regenerate `web-react/public/libsilent/silent.mjs` and `silent.wasm`, put Emscripten 4.0.23 on `PATH`, set `OPENSSL_SOURCE` to OpenSSL 3.5.9 source (and optionally `OPENSSL_BUILD` to a cached WASM build directory), and run:

```sh
OPENSSL_SOURCE=/path/to/openssl libsilent/build-wasm.sh
```

Formal verification and interoperability checks:
- **CBMC** verifies memory safety, overflow freedom, overlap rejection, bounds, and failure cleansing on the pure C99 core (`src/silent_core.c`).
- **ProVerif** (`libsilent/verification/check.sh`, or `cmake --build libsilent/build --target verify-protocol`) checks confidentiality and sender/recipient/context agreement on an attacker-controlled network.
- **Native <-> WebAssembly interop** (`libsilent/tests/interop.py`) tests Suite 1, Suite 2, cross-suite envelopes, tampering, truncation, and auth verification across native `libsilent.so` and `silent.mjs`.

## Security Limitations & Rollout

- A valid envelope can be replayed by a malicious relay; applications must deduplicate envelopes (by message ID / signature).
- Static recipient KEM keys do not provide post-compromise forward secrecy for previously recorded envelopes after later seed compromise.
- First contact relies on the HTTPS key directory, with subsequent contacts protected by local key pinning.
- Legacy v1 identities and session key-exchange messages have been completely removed across the backend, web client, and TUI; all identities exclusively use `libsilent` v2 (`sc2:`), defaulting to Suite 2 (`ML-KEM-768 + X25519 + SLH-DSA-SHA2-128f`).
