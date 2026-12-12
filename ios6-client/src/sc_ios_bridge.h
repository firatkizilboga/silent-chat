#ifndef SC_IOS_BRIDGE_H
#define SC_IOS_BRIDGE_H

#include "silent_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Thread-safe mutex-wrapped bridge around sc_client for UIKit (main thread UI +
 * background GCD network queue) and silentchatd notification watermark sync.
 *
 * Also writes a small read-only wakeup metadata file (`<data_dir>/daemon_state.json`
 * containing ONLY { serverUrl, token, lastMessageId } — NEVER keys or passphrase!)
 * so silentchatd can poll for new message IDs while the UI app is locked/closed.
 */

typedef struct sc_ios_bridge sc_ios_bridge;

sc_status sc_ios_bridge_create(
    const char *server_url,
    const char *data_dir,
    const char *ca_bundle_path,
    sc_ios_bridge **out);

void sc_ios_bridge_destroy(sc_ios_bridge *bridge);

/* True if vault.bin exists on disk (show Unlock screen vs Login/Register screen). */
int sc_ios_bridge_has_vault(const sc_ios_bridge *bridge);

/* Identity & vault lifecycle */
sc_status sc_ios_bridge_unlock(sc_ios_bridge *bridge, const char *passphrase);
sc_status sc_ios_bridge_create_identity(sc_ios_bridge *bridge, const char *alias, const char *passphrase);
sc_status sc_ios_bridge_import_identity(sc_ios_bridge *bridge, const char *backup, const char *passphrase);
sc_status sc_ios_bridge_export_identity(sc_ios_bridge *bridge, char **out_text);
sc_status sc_ios_bridge_lock(sc_ios_bridge *bridge);
sc_status sc_ios_bridge_wipe(sc_ios_bridge *bridge);

/* Messaging & sync:
 * Queue operations return immediately (updating local optimistic state under lock);
 * call sc_ios_bridge_pump_http() on a background queue to execute network I/O
 * WITHOUT holding the mutex so UIKit stays 60fps even offline. */
sc_status sc_ios_bridge_pump_http(sc_ios_bridge *bridge);
sc_status sc_ios_bridge_authenticate_and_pump(sc_ios_bridge *bridge);
sc_status sc_ios_bridge_sync_and_pump(sc_ios_bridge *bridge);
sc_status sc_ios_bridge_start_chat_and_pump(sc_ios_bridge *bridge, const char *peer);
sc_status sc_ios_bridge_queue_send_text(sc_ios_bridge *bridge, const char *peer, const char *text, char **out_cid);
sc_status sc_ios_bridge_queue_send_file(
    sc_ios_bridge *bridge,
    const char *peer,
    const char *file_name,
    const char *mime_type,
    const uint8_t *data,
    size_t data_len,
    char **out_cid);
sc_status sc_ios_bridge_queue_retry(sc_ios_bridge *bridge, const char *peer, const char *cid);
sc_status sc_ios_bridge_send_text_and_pump(sc_ios_bridge *bridge, const char *peer, const char *text, char **out_cid);
sc_status sc_ios_bridge_send_file_and_pump(
    sc_ios_bridge *bridge,
    const char *peer,
    const char *file_name,
    const char *mime_type,
    const uint8_t *data,
    size_t data_len,
    char **out_cid);
sc_status sc_ios_bridge_retry_and_pump(sc_ios_bridge *bridge, const char *peer, const char *cid);
sc_status sc_ios_bridge_mark_read(sc_ios_bridge *bridge, const char *peer);
sc_status sc_ios_bridge_reset_pin(sc_ios_bridge *bridge, const char *peer);

/* Queries (caller frees returned buffers with sc_free()) */
sc_status sc_ios_bridge_status_json(sc_ios_bridge *bridge, char **out_json);
sc_status sc_ios_bridge_chats_json(sc_ios_bridge *bridge, char **out_json);
sc_status sc_ios_bridge_messages_json(
    sc_ios_bridge *bridge,
    const char *peer,
    int64_t before_ts,
    int64_t before_id,
    uint32_t limit,
    char **out_json);
sc_status sc_ios_bridge_read_media(
    sc_ios_bridge *bridge,
    const char *blob_id,
    uint8_t **out_data,
    size_t *out_len);
sc_status sc_ios_bridge_poll_event(sc_ios_bridge *bridge, char **out_event_json);

/* Persist non-secret daemon wakeup metadata (serverUrl + lastMessageId + JWT + pollIntervalSec)
 * so silentchatd can wake from deep sleep and check for new encrypted messages. */
sc_status sc_ios_bridge_write_daemon_state(sc_ios_bridge *bridge);
sc_status sc_ios_bridge_set_poll_interval(sc_ios_bridge *bridge, int seconds);

#ifdef __cplusplus
}
#endif

#endif /* SC_IOS_BRIDGE_H */
