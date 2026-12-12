#ifndef LIBSILENTCLIENT_H
#define LIBSILENTCLIENT_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#  ifdef SILENTCLIENT_BUILDING
#    define SC_API __declspec(dllexport)
#  else
#    define SC_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define SC_API __attribute__((visibility("default")))
#else
#  define SC_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Library version (major << 16 | minor << 8 | patch) */
#define SC_VERSION 0x00010000u

/* Default KDF tuning (Argon2id via OpenSSL 3.5; fast on iPod 4G, strong offline) */
#define SC_DEFAULT_ARGON2_MEM_KIB  16384u  /* 16 MiB */
#define SC_DEFAULT_ARGON2_ITERS    3u
#define SC_DEFAULT_ARGON2_LANES    1u

typedef enum sc_status {
    SC_OK                    =   0,
    SC_ERR_BAD_ARG           =  -1,
    SC_ERR_STATE             =  -2,
    SC_ERR_CRYPTO            =  -3,
    SC_ERR_WRONG_PASSPHRASE  =  -4,
    SC_ERR_CORRUPT_VAULT     =  -5,
    SC_ERR_KEY_PIN_MISMATCH  =  -6,
    SC_ERR_NOT_FOUND         =  -7,
    SC_ERR_AUTH_EXPIRED      =  -8,
    SC_ERR_STORAGE           =  -9,
    SC_ERR_NETWORK           = -10,
    SC_ERR_PARSE             = -11,
    SC_ERR_OOM               = -12
} sc_status;

/* Opaque client handle owning all decrypted session state in memory. */
typedef struct sc_client sc_client;

/* Platform-supplied dumb encrypted-blob storage hooks.
 * All payloads passed to write_blob / returned from read_blob are ALREADY
 * authenticated & encrypted by libsilentclient (SCV1 / SCW1 / SCM1).
 * Return 0 on success, non-zero on error.
 * For read_blob: return SC_ERR_NOT_FOUND if key does not exist; allocate
 * *out_data with malloc() (or sc_alloc()) so libsilentclient can sc_free() it. */
typedef struct sc_storage_ops {
    void *user_data;
    int (*write_blob)(const char *key, const uint8_t *data, size_t len, void *user_data);
    int (*read_blob)(const char *key, uint8_t **out_data, size_t *out_len, void *user_data);
    int (*delete_blob)(const char *key, void *user_data);
    /* Optional: delete all persisted blobs on wipe/logout. */
    int (*clear_all)(void *user_data);
} sc_storage_ops;

/* Outbound HTTP request emitted by the sans-I/O protocol engine.
 * Free with sc_http_request_free(). */
typedef struct sc_http_request {
    uint64_t req_id;
    char    *method;      /* "GET" or "POST" */
    char    *path;        /* e.g. "/messages?since=0&limit=100&timeout_seconds=0" */
    char    *auth_token;  /* NULL if unauthenticated endpoint */
    char    *body;        /* UTF-8 JSON body or NULL */
    size_t   body_len;
} sc_http_request;

/* Optional event notification callback (invoked synchronously during state updates).
 * event_json is a UTF-8 JSON object valid for the duration of the callback. */
typedef void (*sc_event_cb)(const char *event_json, void *user_data);

/* Optional KDF configuration (pass NULL for defaults; useful for fast unit tests). */
typedef struct sc_kdf_params {
    uint32_t mem_kib;
    uint32_t iterations;
    uint32_t lanes;
} sc_kdf_params;

/* =========================================================================
 * Version & Memory Management
 * ========================================================================= */
SC_API uint32_t sc_version(void);
SC_API void    *sc_alloc(size_t size);
SC_API void     sc_free(void *ptr);
SC_API void     sc_http_request_free(sc_http_request *req);
SC_API const char *sc_status_string(sc_status status);

/* =========================================================================
 * Lifecycle & Configuration
 * ========================================================================= */

/* Create a new locked client handle targeting server_url (e.g. "https://api.example.com"). */
SC_API sc_status sc_client_create(const char *server_url, sc_client **out);

/* Cleanse all secret key material in RAM and destroy client handle (NULL-safe). */
SC_API void sc_client_free(sc_client *client);

/* Override Argon2id parameters for newly exported vaults (optional). */
SC_API sc_status sc_client_set_kdf_params(sc_client *client, const sc_kdf_params *params);

/* Set WAL compaction threshold (number of encrypted delta blobs before compacting
 * into a fresh vault snapshot; default 64, 0 = always write full vault snapshot). */
SC_API sc_status sc_client_set_wal_compaction_threshold(sc_client *client, uint32_t threshold);

/* Attach dumb blob storage hooks for automatic crash-safe persistence + media blobs. */
SC_API sc_status sc_client_set_storage(sc_client *client, const sc_storage_ops *ops);

/* Register an optional synchronous UI event callback. */
SC_API sc_status sc_client_set_event_callback(sc_client *client, sc_event_cb cb, void *user_data);

/* =========================================================================
 * Identity, Vault Export & State Reconstruction
 * ========================================================================= */

/* Generate a fresh Suite 2 identity in memory, encrypt under passphrase,
 * and prepare registration + login HTTP requests. */
SC_API sc_status sc_client_create_identity(
    sc_client *client,
    const char *alias,
    const char *passphrase);

/* Import an identity backup ("# SilentChat identity: <alias>\nsc2:<b64>\n")
 * or raw ("sc2:<b64>" with explicit alias), encrypt under passphrase, and prepare login. */
SC_API sc_status sc_client_import_identity(
    sc_client *client,
    const char *backup_text,
    const char *override_alias,
    const char *passphrase);

/* Export the unlocked identity in web/CLI-compatible backup format:
 * "# SilentChat identity: <alias>\nsc2:<b64>\n". Caller frees *out_text via sc_free(). */
SC_API sc_status sc_client_export_identity(
    const sc_client *client,
    char **out_text);

/* Export the ENTIRE in-memory client state as a single authenticated SCV1 encrypted
 * vault blob. Caller frees *out_blob via sc_free(). */
SC_API sc_status sc_client_export_state(
    const sc_client *client,
    uint8_t **out_blob,
    size_t *out_len);

/* Reconstruct the ENTIRE in-memory client state from an SCV1 vault blob + passphrase.
 * Validates header AAD & AES-256-GCM tag; returns SC_ERR_WRONG_PASSPHRASE on bad password. */
SC_API sc_status sc_client_import_state(
    sc_client *client,
    const uint8_t *vault_blob,
    size_t vault_len,
    const char *passphrase);

/* Replay one encrypted SCW1 WAL delta blob on top of an already-imported vault.
 * Call in ascending sequence order during crash recovery. */
SC_API sc_status sc_client_replay_wal(
    sc_client *client,
    const uint8_t *wal_blob,
    size_t wal_len);

/* Convenience boot helper when storage ops are attached:
 * Reads "vault" plus any "wal/<seq>" blobs from storage, reconstructs full state,
 * and compacts WAL if needed. */
SC_API sc_status sc_client_unlock_from_storage(
    sc_client *client,
    const char *passphrase);

/* Force immediate compaction of any pending WAL deltas into a fresh "vault" snapshot. */
SC_API sc_status sc_client_compact_vault(sc_client *client);

/* Re-key the vault under a new passphrase (media blobs stay intact via mediaMasterKey). */
SC_API sc_status sc_client_change_passphrase(sc_client *client, const char *new_passphrase);

/* Wipe all in-memory secrets (returns client to locked state without deleting storage). */
SC_API sc_status sc_client_lock(sc_client *client);

/* Wipe all in-memory secrets AND call storage.clear_all() if configured. */
SC_API sc_status sc_client_wipe(sc_client *client);

/* =========================================================================
 * Protocol & Messaging Actions (Sans-I/O)
 * ========================================================================= */

/* Begin register-or-login flow against the server (queues HTTP requests). */
SC_API sc_status sc_client_authenticate(sc_client *client);

/* Ensure a peer exists (fetches & TOFU-pins their public key if not cached) and
 * initializes an empty conversation entry. */
SC_API sc_status sc_client_start_chat(sc_client *client, const char *peer);

/* Send an E2EE TEXT message (optimistic SENDING -> SENT/FAILED, idempotent clientMsgId,
 * automatic SELF_SYNC copy). Optionally returns the assigned clientMsgId via sc_free(). */
SC_API sc_status sc_client_send_text(
    sc_client *client,
    const char *peer,
    const char *text,
    char **out_client_msg_id);

/* Send an E2EE FILE message. Stores encrypted media blob locally (if storage attached),
 * queues upload + SELF_SYNC with idempotent clientMsgId. */
SC_API sc_status sc_client_send_file(
    sc_client *client,
    const char *peer,
    const char *file_name,
    const char *mime_type,
    const uint8_t *data,
    size_t data_len,
    char **out_client_msg_id);

/* Retry a failed outgoing message by clientMsgId (reuses exact clientMsgId & timestamp). */
SC_API sc_status sc_client_retry_message(sc_client *client, const char *peer, const char *client_msg_id);

/* Queue an ordered catch-up sync (GET /messages?since=<watermark>&limit=100&timeout_seconds=0).
 * Safe to call repeatedly; coalesces concurrent syncs automatically. */
SC_API sc_status sc_client_sync(sc_client *client);

/* Mark a conversation as read (clears unread indicator & persists). */
SC_API sc_status sc_client_mark_read(sc_client *client, const char *peer);

/* Explicitly reset a peer's TOFU pin (or all pins when peer == NULL) after user confirmation. */
SC_API sc_status sc_client_reset_peer_pin(sc_client *client, const char *peer);

/* =========================================================================
 * Sans-I/O Network Pump (HTTP + WebSocket)
 * ========================================================================= */

/* Pop the next pending outbound HTTP request, or return SC_ERR_NOT_FOUND if queue is empty. */
SC_API sc_status sc_client_next_http_request(sc_client *client, sc_http_request *out_req);

/* Feed the HTTP response for a previously popped req_id.
 * Pass status_code <= 0 to signal a network/transport failure. */
SC_API sc_status sc_client_feed_http_response(
    sc_client *client,
    uint64_t req_id,
    int status_code,
    const uint8_t *body,
    size_t body_len);

/* Feed an incoming raw JSON text frame received from GET /ws?token=<jwt>. */
SC_API sc_status sc_client_feed_ws_frame(
    sc_client *client,
    const char *frame_json,
    size_t frame_len);

/* Build the WebSocket URL ("wss://.../ws?token=...") for the current JWT. Caller frees. */
SC_API sc_status sc_client_get_ws_url(const sc_client *client, char **out_url);

/* =========================================================================
 * Querying Decrypted State & Events (JSON)
 * ========================================================================= */

/* Return client summary JSON: { unlocked, alias, publicKey, hasToken, lastMessageId,
 * unreadCount, pendingHttpCount }. Caller frees *out_json. */
SC_API sc_status sc_client_get_status_json(const sc_client *client, char **out_json);

/* Return JSON array of chats sorted unread-first, then newest-first:
 * [{ peer, unread, lastMessage, onlineStatus, pinnedFingerprint }]. Caller frees. */
SC_API sc_status sc_client_list_chats_json(const sc_client *client, char **out_json);

/* Return chronological JSON array of decrypted messages for peer (paginated):
 * Pass before_timestamp <= 0 to fetch the newest `limit` messages. Caller frees. */
SC_API sc_status sc_client_get_messages_json(
    const sc_client *client,
    const char *peer,
    int64_t before_timestamp,
    int64_t before_local_id,
    uint32_t limit,
    char **out_json);

/* Load and decrypt a stored attachment media blob by blob_id. Caller frees *out_data. */
SC_API sc_status sc_client_read_media(
    const sc_client *client,
    const char *blob_id,
    uint8_t **out_data,
    size_t *out_len);

/* Pop the next queued UI event JSON (returns SC_ERR_NOT_FOUND when empty). Caller frees. */
SC_API sc_status sc_client_poll_event(sc_client *client, char **out_event_json);

/* =========================================================================
 * Built-in Native Helpers (POSIX / iOS 6 / Linux / macOS — omitted in WASM)
 * ========================================================================= */
#ifndef __EMSCRIPTEN__

/* Create a built-in atomic filesystem storage adapter under `data_dir`
 * (writes vault.scv, wal/<seq>.scw, media/<id>.scm with temp+fsync+rename).
 * Free returned ops user_data with sc_fs_storage_destroy(). */
SC_API sc_status sc_fs_storage_create(const char *data_dir, sc_storage_ops *out_ops);
SC_API void      sc_fs_storage_destroy(sc_storage_ops *ops);

/* Execute a single sc_http_request synchronously over OpenSSL 3.5 TLS 1.3 / HTTP/1.1
 * WITHOUT touching any sc_client locks (lets multi-threaded UIs release their mutex
 * during blocking socket I/O). Caller frees *out_body via sc_free(). */
SC_API sc_status sc_http_execute_native(
    const char *server_url,
    const sc_http_request *req,
    const char *ca_bundle_path,
    int timeout_ms,
    int *out_status_code,
    uint8_t **out_body,
    size_t *out_body_len);

/* Execute all currently queued HTTP requests synchronously over OpenSSL 3.5 TLS 1.3 / HTTP/1.1.
 * ca_bundle_path may be NULL to use default system trust store.
 * Returns number of requests processed in *out_processed (optional). */
SC_API sc_status sc_client_pump_http_native(
    sc_client *client,
    const char *ca_bundle_path,
    int timeout_ms,
    int *out_processed);

#endif /* !__EMSCRIPTEN__ */

#ifdef __cplusplus
}
#endif

#endif /* LIBSILENTCLIENT_H */
