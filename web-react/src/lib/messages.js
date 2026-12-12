import { arrayBufferToBase64 } from './utils.js';

// A signature is over 22 KB encoded. Keep a compact digest so updating unread
// state and deduplication data remains inexpensive for long conversations.
export async function signatureKey(signature) {
    const bytes = new TextEncoder().encode(signature);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return 'sha256:' + arrayBufferToBase64(digest);
}

// A local send and its encrypted self-copy have different database IDs.
// The client ID survives both paths, including older encrypted history.
export function messageKey(message) {
    if ((message.sender === 'Me' || message.encrypted) && message.clientMsgId) return `client:${message.clientMsgId}`;
    if (message.msgId != null) return `msg:${message.msgId}`;
    return `local:${message.id}`;
}

// The same client ID can exist in two chats. Use the same identity as the
// history merge so local sends and their encrypted self-copies stay hidden.
export function hiddenMessageKey(message) {
    return JSON.stringify([message.peer, messageKey(message)]);
}

export function mergeMessages(existing = [], incoming) {
    const merged = new Map();
    for (const message of [...existing, ...incoming]) {
        const key = messageKey(message);
        // Pre-upgrade history may contain both a local row with a skewed
        // device time and a self-copy with a recoverable relay time.
        if (message.id != null && !message.orderId && merged.get(key)?.orderId) continue;
        merged.set(key, message);
    }
    // Equal millisecond timestamps can arrive in either order (e.g. media
    // downloads). The relay assigns the same order ID to both participants.
    return [...merged.values()].sort((a, b) =>
        a.timestamp - b.timestamp ||
        (a.orderId ?? a.msgId ?? Number.MAX_SAFE_INTEGER) - (b.orderId ?? b.msgId ?? Number.MAX_SAFE_INTEGER)
    );
}
