# libsilentclient

Unified, stateful SilentChat client core written in C++17 with a stable C99 ABI (`include/silent_client.h`), built on top of `libsilent` (Suite 2: ML-KEM-768 + X25519 + SLH-DSA-SHA2-128f + AES-256-GCM) and OpenSSL 3.5.

## What `libsilentclient` owns (single source of truth across all platforms)
- **Identity lifecycle:** generate, import (`# SilentChat identity:` / `sc2:`), export, lock, wipe.
- **Encrypted state export & reconstruction (`SCV1` + `SCW1` + `SCM1`):**
  - `SCV1`: Argon2id + AES-256-GCM authenticated vault blob (header bound via AAD). Reconstructs 100% of in-memory state (`sc_client_import_state` / `sc_client_export_state`).
  - `SCW1`: Crash-safe encrypted WAL delta records (`HKDF(vault_key, "wal")`, sequence bound via AAD) with automatic compaction into a fresh `SCV1` snapshot.
  - `SCM1`: Immutable encrypted attachment blobs (`HKDF(mediaMasterKey, "media:" || blobId)`), so passphrase rotation never re-encrypts media and large files stay out of RAM until opened.
- **Protocol & reliability engine (sans-I/O):**
  - Register/login challenge-response + transparent `401` JWT refresh & request replay.
  - TOFU peer key pinning (`KEY_PIN_MISMATCH` blocking + explicit `sc_client_reset_peer_pin`).
  - Optimistic sends (`sending` -> `sent` / `failed`), idempotent `clientMsgId` retries (surviving crash/reload), automatic `SELF_SYNC` reconciliation without duplicates.
  - Ordered HTTP catch-up sync (`GET /messages?since=&limit=100&timeout_seconds=0`), contiguous checkpointing (never skips past failed file downloads; skips >48h expired file 404s), WS + Poll in-flight deduplication, deterministic `(timestamp, orderId, localId)` ordering.
- **Built-in native helpers (omitted on Emscripten WASM):**
  - `sc_fs_storage_create`: atomic POSIX blob store (`temp` + `fsync` + `rename`, `0700`/`0600`).
  - `sc_client_pump_http_native`: OpenSSL 3.5 TLS 1.3 / HTTP/1.1 transport (for iOS 6 `armv7`, CLI, Linux/macOS).

## Build & Test

```sh
make -C libsilentclient all test
```

Outputs `build/libsilentclient.so` and `build/libsilentclient.a`.

## Porting Existing & New Clients

1. **Python CLI (`cli/silent_cli.py`):**
   - Replace `LocalStore` + `SilentClient` + `process_incoming_batch` with thin `ctypes` calls into `libsilentclient.so`, using `sc_fs_storage_create` + `sc_client_pump_http_native`.
   - Existing CLI users migrate once by passing their exported `# SilentChat identity:` file into `sc_client_import_identity` (then `sc_client_sync` replays history).
2. **Web PWA (`web-react/`):**
   - Compile `libsilentclient` (`sc_vault.cpp` + `sc_client.cpp`, excluding `sc_http_posix.cpp`) alongside `libsilent` via Emscripten into `silent.wasm`.
   - Replace `storage.js` with a ~20-line dumb IndexedDB key->`Uint8Array` blob store wired to `sc_storage_ops` (`vault`, `wal/*`, `media/*`).
   - Replace `api.js` and most of `AppContext.jsx` with a ~40-line pump loop connecting `sc_client_next_http_request` -> `fetch()` -> `sc_client_feed_http_response`, `WebSocket.onmessage` -> `sc_client_feed_ws_frame`, and `sc_client_set_event_callback` -> React state updates.
   - Keep `sw.js` + `push.js` + `mediaSw.js` unchanged (UI/browser-only concerns).
   - Migration for existing web users: on first load if old `SilentChatDB` `keys_<alias>` exists without a `vault` blob, decrypt the old seed once, call `sc_client_import_identity`, let `sc_client_sync` pull relay history (plus copy any local attachments via `storeMedia`), then drop legacy stores.
3. **iOS 6 (iPod touch 4G `armv7`):**
   - Cross-compile `OpenSSL 3.5` + `libsilent` + `libsilentclient.a` for `armv7-apple-ios6.0`.
   - Thin Objective-C UIKit app calls `sc_fs_storage_create(Documents/vault)` + `sc_client_pump_http_native` + `sc_client_list_chats_json` / `sc_client_get_messages_json` / `sc_client_send_text` / `sc_client_send_file` — zero Keychain, zero iOS TLS, zero protocol code in Objective-C.
