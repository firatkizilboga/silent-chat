# SilentChat web storage and metadata boundary

After passphrase setup, sensitive local values are encrypted with the user's
passphrase-derived AES-GCM key before they are written to IndexedDB.

Encrypted at rest:

- message text, attachment data, and display sender
- outbox plaintext and attachments
- complete incoming encrypted server envelopes
- message drafts and pending envelopes
- authentication token and seen signatures
- private/public identity material, peer-key pins, and session keys
- selected conversation and unread peers

The following metadata remains plaintext because IndexedDB uses it for lookup,
ordering, recovery, or unlock:

- local alias and passphrase salt
- peer alias, message timestamp, local/server/client IDs
- message direction, kind, and delivery status
- inbox/outbox retry counters, scheduling timestamps, and status
- receive checkpoint and storage schema version
- encrypted payload length

Diagnostic error strings and redundant inbox sender/type fields are not
persisted in plaintext. Database version 5 removes those fields from records
created by version 4.

The production server necessarily observes sender/recipient aliases, message
kind, timing, encrypted payload length, and IP/network metadata. Message and
attachment content is encrypted before transmission. The WebSocket currently
places the bearer token in its URL query, which may be visible to server or
reverse-proxy request logs.

Decrypted content and keys exist in browser memory while the app is unlocked.
Same-origin script execution, a compromised browser/extension, or injected
JavaScript can therefore access them. Keep the frontend dependency surface and
Content Security Policy restrictive. The app makes no third-party runtime font
requests.

For a brand-new identity, key material is temporarily stored without at-rest
encryption until passphrase setup completes. Messaging and network receive are
disabled during this setup window, but closing the browser before setup can
leave that identity record unencrypted. Eliminating this window requires
collecting the passphrase before identity registration.
